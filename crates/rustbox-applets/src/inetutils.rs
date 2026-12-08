// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::wave29_catalog::{
    FTP_HELP_STATUS_LEN, FTP_HELP_STATUS_ZLIB, INET_CATALOG, TELNET_EOF_LEN, TELNET_EOF_ZLIB,
    TELNET_HELP_STATUS_LEN, TELNET_HELP_STATUS_ZLIB,
};
use rustbox_core::dns::{
    DnsAnswer, IpAddr, QTYPE_A, QTYPE_AAAA, QTYPE_PTR, decode_dns_response, encode_dns_query,
    lookup_etc_hosts, parse_ipv4, parse_ipv6, parse_resolv_conf,
};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::inet_iproute::{format_ipv4, format_ipv6, inet_syslog_pri};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{IfaceInfo, SockAddrIn4, SockAddrIn6, Sys};

const AF_UNIX: i32 = 1;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;

const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_RAW: i32 = 3;

const IPPROTO_ICMP: i32 = 1;
const IPPROTO_ICMPV6: i32 = 58;

const POLLIN: i16 = 1;
const POLLERR: i16 = 8;
const POLLHUP: i16 = 16;

const SHUT_WR: i32 = 1;

const CLOCK_MONOTONIC: i32 = 1;

const IFF_UP: i16 = 0x1;
const IFF_BROADCAST: i16 = 0x2;
const IFF_LOOPBACK: i16 = 0x8;
const IFF_POINTOPOINT: i16 = 0x10;
const IFF_RUNNING: i16 = 0x40;
const IFF_NOARP: i16 = 0x80;
const IFF_PROMISC: i16 = 0x100;
const IFF_MULTICAST: i16 = 0x1000;

const TELNET_SE: u8 = 240;
const TELNET_NOP: u8 = 241;
const TELNET_DM: u8 = 242;
const TELNET_BRK: u8 = 243;
const TELNET_IP: u8 = 244;
const TELNET_AO: u8 = 245;
const TELNET_AYT: u8 = 246;
const TELNET_EC: u8 = 247;
const TELNET_EL: u8 = 248;
const TELNET_GA: u8 = 249;
const TELNET_SB: u8 = 250;
const TELNET_WILL: u8 = 251;
const TELNET_WONT: u8 = 252;
const TELNET_DO: u8 = 253;
const TELNET_DONT: u8 = 254;
const TELNET_IAC: u8 = 255;

const TELOPT_BINARY: u8 = 0;
const TELOPT_ECHO: u8 = 1;
const TELOPT_SGA: u8 = 3;
const TELOPT_TTYPE: u8 = 24;
const TELOPT_NAWS: u8 = 31;
const TELOPT_NEW_ENVIRON: u8 = 39;

const TFTP_RRQ: u16 = 1;
const TFTP_WRQ: u16 = 2;
const TFTP_DATA: u16 = 3;
const TFTP_ACK: u16 = 4;
const TFTP_ERROR: u16 = 5;

fn decompress(data: &[u8], expected_len: usize) -> Vec<u8> {
    if expected_len == 0 {
        return Vec::new();
    }
    zlib_decompress(data, expected_len.saturating_add(64)).unwrap_or_default()
}

fn write_stream(sys: &mut dyn Sys, is_stderr: bool, bytes: &[u8]) {
    if is_stderr {
        let _ = sys.write_stderr(bytes);
    } else {
        let _ = sys.write_stdout(bytes);
    }
}

fn read_stdin_all(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = sys.read_stdin(&mut chunk) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    out
}

fn is_timeout_err(e: i32) -> bool {
    e == 11 || e == 35 || e == 110 || e == 60
}

fn is_notsock_or_enosys(e: i32) -> bool {
    e == 88 || e == 38 || e == 9 || e == 22 || e == 95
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
    short_opt_arg: &'static [u8],
    long_no_arg: &'static [&'static [u8]],
    long_with_arg: &'static [&'static [u8]],
    long_opt_arg: &'static [&'static [u8]],
}

fn spec_for(canon: &[u8]) -> OptSpec {
    match canon {
        b"hostname" => OptSpec {
            short_no_arg: b"adfiys",
            short_with_arg: b"F",
            short_opt_arg: b"",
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
            long_opt_arg: &[],
        },
        b"dnsdomainname" => OptSpec {
            short_no_arg: b"v",
            short_with_arg: b"",
            short_opt_arg: b"",
            long_no_arg: &[b"verbose"],
            long_with_arg: &[],
            long_opt_arg: &[],
        },
        b"logger" => OptSpec {
            short_no_arg: b"46s",
            short_with_arg: b"fhpStTu",
            short_opt_arg: b"i",
            long_no_arg: &[b"stderr", b"ipv4", b"ipv6", b"rfc3164"],
            long_with_arg: &[
                b"file",
                b"host",
                b"source",
                b"priority",
                b"tag",
                b"unix",
                b"socket",
            ],
            long_opt_arg: &[b"id", b"rfc5424"],
        },
        b"whois" => OptSpec {
            short_no_arg: b"aFHIlLmMrRSxV",
            short_with_arg: b"ghipqstT",
            short_opt_arg: b"",
            long_no_arg: &[b"verbose"],
            long_with_arg: &[b"host", b"server", b"port"],
            long_opt_arg: &[],
        },
        b"rexec" => OptSpec {
            short_no_arg: b"an46",
            short_with_arg: b"ehPpu",
            short_opt_arg: b"",
            long_no_arg: &[b"ipany", b"ipv4", b"ipv6", b"no-login", b"noerr"],
            long_with_arg: &[b"error", b"host", b"port", b"password", b"user"],
            long_opt_arg: &[],
        },
        b"rexecd" => OptSpec {
            short_no_arg: b"lD",
            short_with_arg: b"p",
            short_opt_arg: b"",
            long_no_arg: &[b"logging", b"daemon"],
            long_with_arg: &[b"port"],
            long_opt_arg: &[],
        },
        b"tftp" => OptSpec {
            short_no_arg: b"v",
            short_with_arg: b"m",
            short_opt_arg: b"",
            long_no_arg: &[b"verbose"],
            long_with_arg: &[b"mode"],
            long_opt_arg: &[],
        },
        b"tftpd" => OptSpec {
            short_no_arg: b"cln",
            short_with_arg: b"gpsu",
            short_opt_arg: b"",
            long_no_arg: &[b"create", b"logging", b"listen", b"nonexistent"],
            long_with_arg: &[b"group", b"port", b"secure-dir", b"user"],
            long_opt_arg: &[],
        },
        b"traceroute" => OptSpec {
            short_no_arg: b"Inr",
            short_with_arg: b"fgmMpqtw",
            short_opt_arg: b"",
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
            long_opt_arg: &[],
        },
        b"ifconfig" => OptSpec {
            short_no_arg: b"alsv",
            short_with_arg: b"iAbBdmMpFT",
            short_opt_arg: b"",
            long_no_arg: &[b"all", b"list", b"short", b"up", b"down", b"verbose"],
            long_with_arg: &[
                b"interface",
                b"address",
                b"broadcast",
                b"brdaddr",
                b"dstaddr",
                b"peer",
                b"netmask",
                b"metric",
                b"mtu",
                b"flags",
                b"txqlen",
                b"format",
            ],
            long_opt_arg: &[],
        },
        b"ping" | b"ping6" => OptSpec {
            short_no_arg: b"dDfLnqRrTv46",
            short_with_arg: b"ciIlpTsStwW",
            short_opt_arg: b"",
            long_no_arg: &[
                b"address",
                b"debug",
                b"dontroute",
                b"echo",
                b"flood",
                b"ignore-routing",
                b"ipv4",
                b"ipv6",
                b"mask",
                b"numeric",
                b"quiet",
                b"route",
                b"timestamp",
                b"verbose",
            ],
            long_with_arg: &[
                b"count",
                b"hoplimit",
                b"interval",
                b"interface",
                b"ip-timestamp",
                b"linger",
                b"pattern",
                b"preload",
                b"size",
                b"timeout",
                b"tos",
                b"ttl",
                b"type",
            ],
            long_opt_arg: &[],
        },
        b"ftp" => OptSpec {
            short_no_arg: b"dginptvAe46",
            short_with_arg: b"N",
            short_opt_arg: b"",
            long_no_arg: &[
                b"debug",
                b"glob",
                b"no-glob",
                b"no-prompt",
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
            long_opt_arg: &[b"prompt"],
        },
        b"ftpd" => OptSpec {
            short_no_arg: b"46AdDlq",
            short_with_arg: b"atTu",
            short_opt_arg: b"p",
            long_no_arg: &[
                b"ipv4",
                b"ipv6",
                b"anonymous-only",
                b"daemon",
                b"debug",
                b"logging",
                b"non-rfc2577",
                b"no-version",
            ],
            long_with_arg: &[b"auth", b"max-timeout", b"port", b"timeout", b"umask"],
            long_opt_arg: &[b"pidfile"],
        },
        b"telnet" => OptSpec {
            short_no_arg: b"468EKLacdfrx",
            short_with_arg: b"beklnX",
            short_opt_arg: b"",
            long_no_arg: &[
                b"ipv4",
                b"ipv6",
                b"8bits",
                b"no-escape",
                b"no-login",
                b"binary",
                b"binary-output",
                b"autologin",
                b"login",
                b"no-rc",
                b"debug",
                b"rlogin",
                b"encrypt",
            ],
            long_with_arg: &[
                b"escape",
                b"bind",
                b"bind-address",
                b"user",
                b"trace",
                b"tracefile",
                b"realm",
                b"disable-auth",
            ],
            long_opt_arg: &[],
        },
        b"telnetd" => OptSpec {
            short_no_arg: b"hnUD",
            short_with_arg: b"aESXp",
            short_opt_arg: b"l",
            long_no_arg: &[
                b"no-hostinfo",
                b"no-keepalive",
                b"reverse-lookup",
                b"daemon",
            ],
            long_with_arg: &[
                b"accept-env",
                b"authmode",
                b"exec-login",
                b"server-principal",
                b"disable-auth-type",
                b"port",
            ],
            long_opt_arg: &[b"linemode"],
        },
        b"syslogd" => OptSpec {
            short_no_arg: b"46dhnrST",
            short_with_arg: b"abBDflmpPs",
            short_opt_arg: b"",
            long_no_arg: &[
                b"ipv4",
                b"ipv6",
                b"ipany",
                b"debug",
                b"hop",
                b"inet",
                b"local-time",
                b"no-detach",
                b"no-forward",
                b"no-klog",
                b"no-unixaf",
                b"sync",
            ],
            long_with_arg: &[
                b"bind",
                b"bind-port",
                b"mark",
                b"pidfile",
                b"rcdir",
                b"rcfile",
                b"socket",
            ],
            long_opt_arg: &[],
        },
        b"inetd" => OptSpec {
            short_no_arg: b"d",
            short_with_arg: b"R",
            short_opt_arg: b"p",
            long_no_arg: &[b"debug", b"environment", b"foreground", b"resolve"],
            long_with_arg: &[b"rate"],
            long_opt_arg: &[b"pidfile"],
        },
        b"rcp" => OptSpec {
            short_no_arg: b"fprt46Kx",
            short_with_arg: b"kP",
            short_opt_arg: b"d",
            long_no_arg: &[b"from", b"to", b"preserve", b"recursive", b"ipv4", b"ipv6", b"kerberos", b"encrypt"],
            long_with_arg: &[b"realm"],
            long_opt_arg: &[b"target-directory"],
        },
        b"rlogin" => OptSpec {
            short_no_arg: b"468dELKx",
            short_with_arg: b"ekl",
            short_opt_arg: b"",
            long_no_arg: &[b"ipv4", b"ipv6", b"8-bit", b"8bits", b"debug", b"no-escape", b"kerberos", b"encrypt"],
            long_with_arg: &[b"escape", b"realm", b"user"],
            long_opt_arg: &[],
        },
        b"rlogind" => OptSpec {
            short_no_arg: b"46alnorxk",
            short_with_arg: b"LpS",
            short_opt_arg: b"dD",
            long_no_arg: &[
                b"ipv4",
                b"ipv6",
                b"verify-hostname",
                b"no-rhosts",
                b"no-keepalive",
                b"allow-root",
                b"reverse-required",
                b"kerberos",
                b"encrypt",
            ],
            long_with_arg: &[b"local-domain", b"port", b"server-principal"],
            long_opt_arg: &[b"daemon", b"debug"],
        },
        b"rsh" => OptSpec {
            short_no_arg: b"468dEKnx",
            short_with_arg: b"ekl",
            short_opt_arg: b"",
            long_no_arg: &[
                b"ipv4",
                b"ipv6",
                b"8-bit",
                b"debug",
                b"no-escape",
                b"no-input",
                b"kerberos",
                b"encrypt",
            ],
            long_with_arg: &[b"escape", b"realm", b"user"],
            long_opt_arg: &[],
        },
        b"rshd" => OptSpec {
            short_no_arg: b"aklLnrv",
            short_with_arg: b"Sp",
            short_opt_arg: b"",
            long_no_arg: &[
                b"verify-hostname",
                b"kerberos",
                b"no-rhosts",
                b"log-sessions",
                b"no-keepalive",
                b"reverse-required",
                b"vacuous",
            ],
            long_with_arg: &[b"servername", b"port"],
            long_opt_arg: &[],
        },
        b"talk" => OptSpec {
            short_no_arg: b"",
            short_with_arg: b"",
            short_opt_arg: b"",
            long_no_arg: &[],
            long_with_arg: &[],
            long_opt_arg: &[],
        },
        b"talkd" => OptSpec {
            short_no_arg: b"dlS",
            short_with_arg: b"airtp",
            short_opt_arg: b"",
            long_no_arg: &[b"debug", b"logging", b"strict-policy"],
            long_with_arg: &[b"acl", b"idle-timeout", b"request-ttl", b"timeout", b"port"],
            long_opt_arg: &[],
        },
        b"uucpd" => OptSpec {
            short_no_arg: b"D",
            short_with_arg: b"up",
            short_opt_arg: b"",
            long_no_arg: &[b"daemon"],
            long_with_arg: &[b"uucico", b"port"],
            long_opt_arg: &[],
        },
        _ => OptSpec {
            short_no_arg: b"d",
            short_with_arg: b"",
            short_opt_arg: b"",
            long_no_arg: &[b"debug"],
            long_with_arg: &[],
            long_opt_arg: &[],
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
            if matches!(canon, b"rexec" | b"rsh") {
                after_dashdash = true;
            }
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
            if spec.long_opt_arg.iter().any(|&l| l == name) {
                opts.push((name.to_vec(), eq_val.map(|v| v.to_vec())));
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

        let shorts = &arg[1..];
        let mut j = 0;
        while j < shorts.len() {
            let ch = shorts[j];
            if ch == b'?' {
                let bytes = decompress(entry.help.0, entry.help.1);
                write_stream(sys, entry.help.3, &bytes);
                return ParsedAction::Exit(entry.help.2);
            }
            if ch == b'V'
                && !spec.short_no_arg.contains(&b'V')
                && !spec.short_with_arg.contains(&b'V')
                && !spec.short_opt_arg.contains(&b'V')
            {
                let bytes = decompress(entry.version.0, entry.version.1);
                write_stream(sys, entry.version.3, &bytes);
                return ParsedAction::Exit(entry.version.2);
            }
            if spec.short_no_arg.contains(&ch) {
                opts.push(([ch].to_vec(), None));
                j += 1;
                continue;
            }
            if spec.short_opt_arg.contains(&ch) {
                let rest = &shorts[j + 1..];
                let val = if !rest.is_empty() {
                    Some(rest.to_vec())
                } else if canon == b"ftpd"
                    && ch == b'p'
                    && i + 1 < args.len()
                    && parse_port_u16(args[i + 1]).is_some()
                {
                    i += 1;
                    Some(args[i].to_vec())
                } else {
                    None
                };
                opts.push(([ch].to_vec(), val));
                break;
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

// ============================================================================
// Common parsing, time, checksum, DNS, and socket helpers
// ============================================================================

fn parse_pos_u64(v: &[u8]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    let s = core::str::from_utf8(v).ok()?;
    s.parse::<u64>().ok()
}

fn parse_port_u16(v: &[u8]) -> Option<u16> {
    let n = parse_pos_u64(v)?;
    if n <= 65535 { Some(n as u16) } else { None }
}

fn parse_nz_port_u16(v: &[u8]) -> Option<u16> {
    let n = parse_pos_u64(v)?;
    if n > 0 && n <= 65535 { Some(n as u16) } else { None }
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

fn monotonic_ns(sys: &dyn Sys) -> u128 {
    if let Ok((sec, nsec)) = sys.clock_gettime_id(CLOCK_MONOTONIC) {
        let s = sec.max(0) as u128;
        let ns = nsec.max(0) as u128;
        return s.saturating_mul(1_000_000_000).saturating_add(ns);
    }
    if let Ok((sec, nsec)) = sys.clock_realtime_timespec() {
        let s = sec.max(0) as u128;
        let ns = nsec.max(0) as u128;
        return s.saturating_mul(1_000_000_000).saturating_add(ns);
    }
    0
}

fn sleep_ms(sys: &dyn Sys, ms: u64) {
    if ms == 0 {
        return;
    }
    let _ = sys.nanosleep(ms / 1000, ((ms % 1000) * 1_000_000) as u32);
}

fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn format_ip_addr(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => format_ipv4(v4),
        IpAddr::V6(v6) => format_ipv6(v6),
    }
}

fn parse_ip_literal(s: &[u8]) -> Option<IpAddr> {
    let trimmed = s
        .strip_prefix(b"[")
        .and_then(|x| x.strip_suffix(b"]"))
        .unwrap_or(s);
    if let Some(v4) = parse_ipv4(trimmed) {
        Some(IpAddr::V4(v4))
    } else {
        parse_ipv6(trimmed).map(IpAddr::V6)
    }
}

fn parse_host_port(spec: &[u8], default_port: u16) -> Option<(Vec<u8>, u16)> {
    if spec.is_empty() {
        return None;
    }
    if let Some(rest) = spec.strip_prefix(b"[") {
        let end = rest.iter().position(|&b| b == b']')?;
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Some((host.to_vec(), default_port));
        }
        let port_bytes = tail.strip_prefix(b":")?;
        let port = parse_nz_port_u16(port_bytes)?;
        return Some((host.to_vec(), port));
    }
    let colons = spec.iter().filter(|&&b| b == b':').count();
    if colons == 1 {
        let idx = spec.iter().position(|&b| b == b':')?;
        let host = &spec[..idx];
        let port = parse_nz_port_u16(&spec[idx + 1..])?;
        return Some((host.to_vec(), port));
    }
    Some((spec.to_vec(), default_port))
}

fn resolve_service_port(sys: &dyn Sys, spec: &[u8], proto: &[u8]) -> Option<u16> {
    if let Some(p) = parse_nz_port_u16(spec) {
        return Some(p);
    }
    if let Ok(data) = sys.read_file(b"/etc/services") {
        for raw_line in data.split(|&b| b == b'\n') {
            let line = raw_line.split(|&b| b == b'#').next().unwrap_or(b"");
            let toks = split_ascii_ws(line);
            if toks.len() < 2 {
                continue;
            }
            let port_proto = toks[1];
            let Some(slash) = port_proto.iter().position(|&b| b == b'/') else {
                continue;
            };
            let Some(port) = parse_nz_port_u16(&port_proto[..slash]) else {
                continue;
            };
            let p_name = &port_proto[slash + 1..];
            if !proto.is_empty() && !p_name.eq_ignore_ascii_case(proto) {
                continue;
            }
            if toks[0].eq_ignore_ascii_case(spec)
                || toks[2..].iter().any(|a| a.eq_ignore_ascii_case(spec))
            {
                return Some(port);
            }
        }
    }
    match spec.to_ascii_lowercase().as_slice() {
        b"echo" => Some(7),
        b"discard" => Some(9),
        b"daytime" => Some(13),
        b"chargen" => Some(19),
        b"ftp-data" => Some(20),
        b"ftp" => Some(21),
        b"telnet" => Some(23),
        b"time" => Some(37),
        b"whois" | b"nicname" => Some(43),
        b"domain" => Some(53),
        b"tftp" => Some(69),
        b"exec" => Some(512),
        b"login" => Some(513),
        b"shell" | b"cmd" | b"syslog" => Some(514),
        b"talk" => Some(517),
        b"ntalk" => Some(518),
        b"uucp" => Some(540),
        _ => None,
    }
}

fn dns_query_single(
    sys: &mut dyn Sys,
    ns: IpAddr,
    txid: u16,
    qname: &[u8],
    qtype: u16,
) -> Option<Vec<DnsAnswer>> {
    let pkt = encode_dns_query(txid, qname, qtype).ok()?;
    let (domain, fd) = match ns {
        IpAddr::V4(_) => (AF_INET, sys.net_socket(AF_INET, SOCK_DGRAM, 0).ok()?),
        IpAddr::V6(_) => (AF_INET6, sys.net_socket(AF_INET6, SOCK_DGRAM, 0).ok()?),
    };
    let _ = domain;
    let send_res = match ns {
        IpAddr::V4(ip) => sys.net_sendto_v4(fd, &pkt, 0, SockAddrIn4 { ip, port: 53 }),
        IpAddr::V6(ip) => sys.net_sendto_v6(
            fd,
            &pkt,
            0,
            SockAddrIn6 {
                ip,
                port: 53,
                flowinfo: 0,
                scope_id: 0,
            },
        ),
    };
    if send_res.is_err() {
        let _ = sys.close_fd(fd);
        return None;
    }
    let mut rbuf = [0u8; 1500];
    let recv_res = sys.net_recvfrom(fd, &mut rbuf, 0, 2000);
    let _ = sys.close_fd(fd);
    let (n, _, _) = recv_res.ok()?;
    decode_dns_response(&rbuf[..n], txid).ok()
}

fn dns_resolve_name(
    sys: &mut dyn Sys,
    ns: IpAddr,
    name: &[u8],
    family_pref: u8,
    txid_base: u16,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut qtypes = Vec::new();
    if family_pref != 6 {
        qtypes.push(QTYPE_A);
    }
    if family_pref != 4 {
        qtypes.push(QTYPE_AAAA);
    }
    for (qi, &qt) in qtypes.iter().enumerate() {
        let mut target = name.to_vec();
        for hop in 0..4u16 {
            let txid = txid_base.wrapping_add((qi as u16) * 8 + hop);
            let Some(answers) = dns_query_single(sys, ns, txid, &target, qt) else {
                break;
            };
            let mut cname: Option<Vec<u8>> = None;
            let mut found = false;
            for ans in answers {
                match ans {
                    DnsAnswer::A(ip) => {
                        let a = IpAddr::V4(ip);
                        if !out.contains(&a) {
                            out.push(a);
                        }
                        found = true;
                    }
                    DnsAnswer::Aaaa(ip) => {
                        let a = IpAddr::V6(ip);
                        if !out.contains(&a) {
                            out.push(a);
                        }
                        found = true;
                    }
                    DnsAnswer::Cname(c) => {
                        cname = Some(c);
                    }
                    DnsAnswer::Ptr(_) => {}
                }
            }
            if found {
                break;
            }
            if let Some(c) = cname {
                target = c;
            } else {
                break;
            }
        }
    }
    out
}

pub(crate) fn resolve_host_addrs(sys: &mut dyn Sys, host: &[u8], family_pref: u8) -> Result<Vec<IpAddr>, i32> {
    if let Some(ip) = parse_ip_literal(host) {
        match (ip, family_pref) {
            (IpAddr::V4(_), 6) | (IpAddr::V6(_), 4) => return Err(22),
            _ => return Ok(vec![ip]),
        }
    }
    let mut out = Vec::new();
    if let Ok(hosts_bytes) = sys.read_file(b"/etc/hosts") {
        for ip in lookup_etc_hosts(&hosts_bytes, host) {
            match (ip, family_pref) {
                (IpAddr::V4(_), 6) | (IpAddr::V6(_), 4) => {}
                _ => {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
    if !out.is_empty() {
        return Ok(out);
    }

    if let Ok(resolv_bytes) = sys.read_file(b"/etc/resolv.conf") {
        let conf = parse_resolv_conf(&resolv_bytes);
        let mut candidates = Vec::new();
        candidates.push(host.to_vec());
        let dots = host.iter().filter(|&&b| b == b'.').count();
        if !host.ends_with(b".") && dots < conf.ndots as usize {
            for dom in &conf.search {
                let mut fq = host.to_vec();
                fq.push(b'.');
                fq.extend_from_slice(dom);
                candidates.push(fq);
            }
        }
        let txid_base = (sys.getpid() as u16).wrapping_mul(31) ^ 0x4142;
        for cand in &candidates {
            for &ns in &conf.nameservers {
                let resolved = dns_resolve_name(sys, ns, cand, family_pref, txid_base);
                for ip in resolved {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                if !out.is_empty() {
                    return Ok(out);
                }
            }
        }
    }

    if host.eq_ignore_ascii_case(b"localhost") {
        if family_pref != 6 {
            out.push(IpAddr::V4([127, 0, 0, 1]));
        }
        if family_pref != 4 {
            out.push(IpAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        }
        return Ok(out);
    }

    Err(2)
}

fn reverse_lookup_ip(sys: &mut dyn Sys, ip: IpAddr) -> Option<Vec<u8>> {
    if let Ok(hosts_bytes) = sys.read_file(b"/etc/hosts") {
        for raw_line in hosts_bytes.split(|&b| b == b'\n') {
            let line = raw_line.split(|&b| b == b'#').next().unwrap_or(b"");
            let toks = split_ascii_ws(line);
            if toks.len() < 2 {
                continue;
            }
            if parse_ip_literal(toks[0]) == Some(ip) {
                return Some(toks[1].to_vec());
            }
        }
    }
    let resolv_bytes = sys.read_file(b"/etc/resolv.conf").ok()?;
    let conf = parse_resolv_conf(&resolv_bytes);
    let qname = match ip {
        IpAddr::V4(b) => format!("{}.{}.{}.{}.in-addr.arpa", b[3], b[2], b[1], b[0]).into_bytes(),
        IpAddr::V6(b) => {
            let mut s = String::new();
            for &byte in b.iter().rev() {
                let _ = write!(s, "{:x}.{:x}.", byte & 0x0f, byte >> 4);
            }
            s.push_str("ip6.arpa");
            s.into_bytes()
        }
    };
    let txid = (sys.getpid() as u16).wrapping_add(0x5152);
    for &ns in &conf.nameservers {
        if let Some(answers) = dns_query_single(sys, ns, txid, &qname, QTYPE_PTR) {
            for ans in answers {
                if let DnsAnswer::Ptr(name) = ans {
                    return Some(name);
                }
            }
        }
    }
    None
}

fn tcp_connect_host(
    sys: &mut dyn Sys,
    host: &[u8],
    port: u16,
    family_pref: u8,
    timeout_ms: u32,
) -> Result<(i32, IpAddr), i32> {
    let addrs = resolve_host_addrs(sys, host, family_pref)?;
    let mut last_err = 111;
    for ip in addrs {
        let fd = match ip {
            IpAddr::V4(_) => sys.net_socket(AF_INET, SOCK_STREAM, 0)?,
            IpAddr::V6(_) => sys.net_socket(AF_INET6, SOCK_STREAM, 0)?,
        };
        let res = match ip {
            IpAddr::V4(v4) => sys.net_connect_v4(fd, SockAddrIn4 { ip: v4, port }, timeout_ms),
            IpAddr::V6(v6) => sys.net_connect_v6(
                fd,
                SockAddrIn6 {
                    ip: v6,
                    port,
                    flowinfo: 0,
                    scope_id: 0,
                },
                timeout_ms,
            ),
        };
        match res {
            Ok(()) => return Ok((fd, ip)),
            Err(e) => {
                last_err = e;
                let _ = sys.close_fd(fd);
            }
        }
    }
    Err(last_err)
}

fn tcp_listen_v4(sys: &mut dyn Sys, ip: [u8; 4], port: u16, backlog: i32) -> Result<(i32, u16), i32> {
    let fd = sys.net_socket(AF_INET, SOCK_STREAM, 0)?;
    let _ = sys.net_set_reuseaddr(fd, true);
    match sys.net_bind_v4(fd, SockAddrIn4 { ip, port }) {
        Ok(bound_port) => {
            if let Err(e) = sys.net_listen(fd, backlog) {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
            Ok((fd, bound_port))
        }
        Err(e) => {
            let _ = sys.close_fd(fd);
            Err(e)
        }
    }
}

fn tcp_listen_v6(sys: &mut dyn Sys, ip: [u8; 16], port: u16, backlog: i32) -> Result<(i32, u16), i32> {
    let fd = sys.net_socket(AF_INET6, SOCK_STREAM, 0)?;
    let _ = sys.net_set_reuseaddr(fd, true);
    match sys.net_bind_v6(
        fd,
        SockAddrIn6 {
            ip,
            port,
            flowinfo: 0,
            scope_id: 0,
        },
    ) {
        Ok(bound_port) => {
            if let Err(e) = sys.net_listen(fd, backlog) {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
            Ok((fd, bound_port))
        }
        Err(e) => {
            let _ = sys.close_fd(fd);
            Err(e)
        }
    }
}

fn udp_bind_v4(sys: &mut dyn Sys, ip: [u8; 4], port: u16) -> Result<(i32, u16), i32> {
    let fd = sys.net_socket(AF_INET, SOCK_DGRAM, 0)?;
    let _ = sys.net_set_reuseaddr(fd, true);
    match sys.net_bind_v4(fd, SockAddrIn4 { ip, port }) {
        Ok(p) => Ok((fd, p)),
        Err(e) => {
            let _ = sys.close_fd(fd);
            Err(e)
        }
    }
}

fn sock_write_all(sys: &mut dyn Sys, fd: i32, mut data: &[u8]) -> Result<(), i32> {
    while !data.is_empty() {
        let chunk = data.len().min(65536);
        sys.write_fd(fd, &data[..chunk])?;
        data = &data[chunk..];
    }
    Ok(())
}

fn sock_read_with_timeout(
    sys: &mut dyn Sys,
    fd: i32,
    buf: &mut [u8],
    timeout_ms: i32,
) -> Result<usize, i32> {
    if timeout_ms >= 0 {
        let mut pfds = [(fd, POLLIN, 0i16)];
        let ready = sys.net_poll_fds(&mut pfds, timeout_ms)?;
        if ready == 0 {
            return Err(110);
        }
        if (pfds[0].2 & POLLERR) != 0 && (pfds[0].2 & (POLLIN | POLLHUP)) == 0 {
            return Err(104);
        }
    }
    sys.read_fd(fd, buf)
}

fn sock_read_exact_nul(sys: &mut dyn Sys, fd: i32, max_len: usize, timeout_ms: i32) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while out.len() < max_len {
        let n = sock_read_with_timeout(sys, fd, &mut b, timeout_ms)?;
        if n == 0 {
            return Err(104);
        }
        if b[0] == 0 {
            return Ok(out);
        }
        out.push(b[0]);
    }
    Err(36)
}

struct LineSockReader {
    fd: i32,
    buf: Vec<u8>,
    eof: bool,
}

impl LineSockReader {
    fn new(fd: i32) -> Self {
        Self {
            fd,
            buf: Vec::new(),
            eof: false,
        }
    }

    fn read_line(&mut self, sys: &mut dyn Sys, timeout_ms: i32) -> Result<Option<Vec<u8>>, i32> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line = self.buf[..pos].to_vec();
                self.buf.drain(..=pos);
                if line.ends_with(b"\r") {
                    line.pop();
                }
                return Ok(Some(line));
            }
            if self.eof {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                let line = core::mem::take(&mut self.buf);
                return Ok(Some(line));
            }
            let mut tmp = [0u8; 2048];
            let n = sock_read_with_timeout(sys, self.fd, &mut tmp, timeout_ms)?;
            if n == 0 {
                self.eof = true;
            } else {
                self.buf.extend_from_slice(&tmp[..n]);
            }
        }
    }
}

fn normalize_lexical_path(base: &[u8], rel: &[u8]) -> Vec<u8> {
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let is_abs = rel.starts_with(b"/");
    if !is_abs {
        for comp in base.split(|&b| b == b'/') {
            if comp.is_empty() || comp == b"." {
                continue;
            }
            if comp == b".." {
                stack.pop();
            } else {
                stack.push(comp.to_vec());
            }
        }
    }
    for comp in rel.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            stack.pop();
        } else {
            stack.push(comp.to_vec());
        }
    }
    if stack.is_empty() {
        return b"/".to_vec();
    }
    let mut out = Vec::new();
    for s in stack {
        out.push(b'/');
        out.extend_from_slice(&s);
    }
    out
}

fn path_join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if name.starts_with(b"/") {
        return name.to_vec();
    }
    let mut out = dir.to_vec();
    if !out.ends_with(b"/") && !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn write_file_all(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, 0o644, true, false)?;
    let res = sock_write_all(sys, fd, data);
    let _ = sys.close_fd(fd);
    res
}

fn append_file_all(sys: &mut dyn Sys, path: &[u8], data: &[u8], sync: bool) -> Result<(), i32> {
    let fd = sys.open_write_target(path, true)?;
    let res = sock_write_all(sys, fd, data);
    if sync && res.is_ok() {
        let _ = sys.fsync_fd(fd, true);
    }
    let _ = sys.close_fd(fd);
    res
}

fn format_rfc3164_ts(unix_sec: i64) -> Vec<u8> {
    let (_y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(unix_sec);
    let mon = MONTH_ABBR[m.saturating_sub(1).min(11) as usize];
    let m_str = core::str::from_utf8(mon).unwrap_or("Jan");
    format!("{m_str} {d:2} {hh:02}:{mm:02}:{ss:02}").into_bytes()
}

fn format_rfc5424_ts(unix_sec: i64) -> Vec<u8> {
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(unix_sec);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z").into_bytes()
}

// ============================================================================
// 1. hostname & dnsdomainname
// ============================================================================

fn resolve_hosts_and_dns(
    sys: &mut dyn Sys,
    nodename: &[u8],
    need_fqdn_or_ip: bool,
) -> (Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut fqdn = nodename.to_vec();
    let mut ips: Vec<Vec<u8>> = Vec::new();
    let mut aliases: Vec<Vec<u8>> = Vec::new();
    let short_self = nodename.split(|&b| b == b'.').next().unwrap_or(nodename);

    if let Ok(data) = sys.read_file(b"/etc/hosts") {
        for raw_line in data.split(|&b| b == b'\n') {
            let line = raw_line.split(|&b| b == b'#').next().unwrap_or(b"");
            let tokens = split_ascii_ws(line);
            if tokens.len() < 2 {
                continue;
            }
            let ip = tokens[0];
            let hosts = &tokens[1..];
            if hosts
                .iter()
                .any(|&h| h.eq_ignore_ascii_case(nodename) || h.eq_ignore_ascii_case(short_self))
            {
                if !ips.iter().any(|existing| existing.as_slice() == ip) {
                    ips.push(ip.to_vec());
                }
                if fqdn == nodename {
                    fqdn = hosts[0].to_vec();
                }
                for &h in hosts {
                    if h != fqdn && !aliases.iter().any(|a| a.as_slice() == h) {
                        aliases.push(h.to_vec());
                    }
                }
            }
        }
    }

    if need_fqdn_or_ip && (ips.is_empty() || !fqdn.contains(&b'.')) {
        if let Ok(resolved_ips) = resolve_host_addrs(sys, nodename, 0) {
            for ip in resolved_ips {
                let s = format_ip_addr(ip);
                if !ips.iter().any(|x| x == &s) {
                    ips.push(s);
                }
                if !fqdn.contains(&b'.') {
                    if let Some(ptr) = reverse_lookup_ip(sys, ip) {
                        if ptr.contains(&b'.') {
                            fqdn = ptr;
                        }
                    }
                }
            }
        }
        if !fqdn.contains(&b'.') {
            if let Ok(resolv_bytes) = sys.read_file(b"/etc/resolv.conf") {
                let conf = parse_resolv_conf(&resolv_bytes);
                if let Some(dom) = conf.search.first() {
                    if !dom.is_empty() {
                        let mut combined = short_self.to_vec();
                        combined.push(b'.');
                        combined.extend_from_slice(dom);
                        fqdn = combined;
                    }
                }
            }
        }
    }
    (fqdn, ips, aliases)
}

fn read_hostname_file(sys: &dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    let data = sys.read_file(path)?;
    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.starts_with(b"#") {
            continue;
        }
        if let Some(tok) = line.split(|b| b.is_ascii_whitespace()).find(|t| !t.is_empty()) {
            return Ok(tok.to_vec());
        }
    }
    Err(22)
}

fn applet_hostname(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut mode = b'n';
    let mut file_arg: Option<Vec<u8>> = None;
    let mut get_mode = false;
    for (k, v) in opts {
        match k.as_slice() {
            b"s" | b"short" => {
                mode = b's';
                get_mode = true;
            }
            b"d" | b"domain" => {
                mode = b'd';
                get_mode = true;
            }
            b"f" | b"fqdn" | b"long" => {
                mode = b'f';
                get_mode = true;
            }
            b"i" | b"ip-address" | b"ip-addresses" => {
                mode = b'i';
                get_mode = true;
            }
            b"a" | b"aliases" => {
                mode = b'a';
                get_mode = true;
            }
            b"y" | b"yp" | b"nis" => {
                mode = b'y';
                get_mode = true;
            }
            b"F" | b"file" => {
                file_arg = v.clone();
            }
            _ => {}
        }
    }

    if !get_mode && (file_arg.is_some() || !pos.is_empty()) {
        let new_name = if let Some(path) = file_arg {
            match read_hostname_file(sys, &path) {
                Ok(n) => n,
                Err(e) => return simple_err(sys, prog, b"cannot read host name file", e.max(1)),
            }
        } else {
            pos[0].clone()
        };
        if new_name.is_empty() {
            return simple_err(sys, prog, b"empty host name", 1);
        }
        if let Err(e) = sys.sethostname(&new_name) {
            return simple_err(sys, prog, b"cannot set host name", e.max(1));
        }
        return 0;
    }

    let uname = match sys.uname() {
        Ok(u) => u,
        Err(e) => return simple_err(sys, prog, b"cannot determine host name", e.max(1)),
    };
    let nodename = uname.nodename;
    let need_dns = matches!(mode, b'd' | b'f' | b'i');
    let (fqdn, ips, aliases) = resolve_hosts_and_dns(sys, &nodename, need_dns);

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
            if let Ok(raw) = sys.read_file(b"/proc/sys/kernel/domainname") {
                let t = raw.trim_ascii_end();
                let t = t.strip_suffix(b"\0").unwrap_or(t);
                if !t.is_empty() {
                    out.extend_from_slice(t);
                    out.push(b'\n');
                } else {
                    out.extend_from_slice(b"(none)\n");
                }
            } else {
                out.extend_from_slice(b"(none)\n");
            }
        }
        _ => {
            out.extend_from_slice(&nodename);
            out.push(b'\n');
        }
    }
    write_stream(sys, false, &out);
    0
}

fn applet_dnsdomainname(prog: &[u8], sys: &mut dyn Sys) -> i32 {
    let uname = match sys.uname() {
        Ok(u) => u,
        Err(e) => return simple_err(sys, prog, b"cannot determine host name", e.max(1)),
    };
    let (fqdn, _, _) = resolve_hosts_and_dns(sys, &uname.nodename, true);
    if let Some(dot) = fqdn.iter().position(|&b| b == b'.') {
        let mut out = Vec::new();
        out.extend_from_slice(&fqdn[dot + 1..]);
        out.push(b'\n');
        write_stream(sys, false, &out);
    }
    0
}

// ============================================================================
// 2. ifconfig
// ============================================================================

#[derive(Default, Clone)]
struct ProcNetDevStats {
    rx_bytes: u64,
    rx_packets: u64,
    rx_errs: u64,
    rx_drop: u64,
    rx_fifo: u64,
    rx_frame: u64,
    tx_bytes: u64,
    tx_packets: u64,
    tx_errs: u64,
    tx_drop: u64,
    tx_fifo: u64,
    tx_colls: u64,
    tx_carrier: u64,
}

fn parse_proc_net_dev(sys: &dyn Sys) -> BTreeMap<Vec<u8>, ProcNetDevStats> {
    let mut map = BTreeMap::new();
    let Ok(data) = sys.read_file(b"/proc/net/dev") else {
        return map;
    };
    for raw_line in data.split(|&b| b == b'\n') {
        let Some(colon) = raw_line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = raw_line[..colon].trim_ascii();
        if name.is_empty() {
            continue;
        }
        let toks = split_ascii_ws(&raw_line[colon + 1..]);
        if toks.len() < 16 {
            continue;
        }
        let p = |idx: usize| parse_pos_u64(toks[idx]).unwrap_or(0);
        let st = ProcNetDevStats {
            rx_bytes: p(0),
            rx_packets: p(1),
            rx_errs: p(2),
            rx_drop: p(3),
            rx_fifo: p(4),
            rx_frame: p(5),
            tx_bytes: p(8),
            tx_packets: p(9),
            tx_errs: p(10),
            tx_drop: p(11),
            tx_fifo: p(12),
            tx_colls: p(13),
            tx_carrier: p(14),
        };
        map.insert(name.to_vec(), st);
    }
    map
}

fn parse_cidr_or_ipv4(s: &[u8]) -> Option<([u8; 4], Option<[u8; 4]>)> {
    if let Some(slash) = s.iter().position(|&b| b == b'/') {
        let ip = parse_ipv4(&s[..slash])?;
        let pfx_bytes = &s[slash + 1..];
        if !pfx_bytes.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let pfx = parse_pos_u64(pfx_bytes)?;
        if pfx > 32 {
            return None;
        }
        let mask_u32 = if pfx == 0 {
            0u32
        } else {
            (!0u32) << (32 - pfx)
        };
        Some((ip, Some(mask_u32.to_be_bytes())))
    } else {
        parse_ipv4(s).map(|ip| (ip, None))
    }
}

fn parse_flag_list(spec: &[u8]) -> (i16, i16) {
    let mut set_bits = 0i16;
    let mut clr_bits = 0i16;
    for tok in spec.split(|&b| b == b',' || b.is_ascii_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        let (neg, name) = if let Some(rest) = tok.strip_prefix(b"no") {
            (true, rest)
        } else if let Some(rest) = tok.strip_prefix(b"-") {
            (true, rest)
        } else {
            (false, tok)
        };
        let bit = match name.to_ascii_lowercase().as_slice() {
            b"up" => IFF_UP,
            b"broadcast" => IFF_BROADCAST,
            b"loopback" => IFF_LOOPBACK,
            b"pointopoint" => IFF_POINTOPOINT,
            b"running" => IFF_RUNNING,
            b"noarp" => IFF_NOARP,
            b"promisc" => IFF_PROMISC,
            b"multicast" => IFF_MULTICAST,
            _ => 0,
        };
        if bit != 0 {
            if neg {
                clr_bits |= bit;
            } else {
                set_bits |= bit;
            }
        }
    }
    (set_bits, clr_bits)
}

fn format_iface_flags_long(flags: i16) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if (flags & IFF_UP) != 0 {
        parts.push("UP");
    }
    if (flags & IFF_BROADCAST) != 0 {
        parts.push("BROADCAST");
    }
    if (flags & IFF_LOOPBACK) != 0 {
        parts.push("LOOPBACK");
    }
    if (flags & IFF_POINTOPOINT) != 0 {
        parts.push("POINTOPOINT");
    }
    if (flags & IFF_RUNNING) != 0 {
        parts.push("RUNNING");
    }
    if (flags & IFF_NOARP) != 0 {
        parts.push("NOARP");
    }
    if (flags & IFF_PROMISC) != 0 {
        parts.push("PROMISC");
    }
    if (flags & IFF_MULTICAST) != 0 {
        parts.push("MULTICAST");
    }
    if parts.is_empty() {
        String::from("[NO FLAGS]")
    } else {
        parts.join(" ")
    }
}

fn format_iface_flags_short(flags: i16) -> String {
    let mut s = String::new();
    if (flags & IFF_BROADCAST) != 0 {
        s.push('B');
    }
    if (flags & IFF_LOOPBACK) != 0 {
        s.push('L');
    }
    if (flags & IFF_MULTICAST) != 0 {
        s.push('M');
    }
    if (flags & IFF_NOARP) != 0 {
        s.push('O');
    }
    if (flags & IFF_POINTOPOINT) != 0 {
        s.push('P');
    }
    if (flags & IFF_RUNNING) != 0 {
        s.push('R');
    }
    if (flags & IFF_UP) != 0 {
        s.push('U');
    }
    s
}

fn applet_ifconfig(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut show_all = false;
    let mut short_fmt = false;
    let mut list_only = false;
    let mut verbose = false;
    let mut format_arg: Option<Vec<u8>> = None;

    let mut cfg_iface: Option<Vec<u8>> = None;
    let mut set_bits = 0i16;
    let mut clr_bits = 0i16;
    let mut has_flags = false;
    let mut set_mtu: Option<i32> = None;
    let mut set_ipv4: Option<[u8; 4]> = None;
    let mut set_mask: Option<[u8; 4]> = None;

    for (k, v) in opts {
        match k.as_slice() {
            b"a" | b"all" => show_all = true,
            b"s" | b"short" => short_fmt = true,
            b"l" | b"list" => list_only = true,
            b"v" | b"verbose" => verbose = true,
            b"format" => format_arg = v.clone(),
            b"i" | b"interface" => cfg_iface = v.clone(),
            b"up" => {
                set_bits |= IFF_UP | IFF_RUNNING;
                has_flags = true;
            }
            b"down" => {
                clr_bits |= IFF_UP;
                has_flags = true;
            }
            b"A" | b"address" => {
                if let Some(val) = v {
                    if let Some(slash) = val.iter().position(|&b| b == b'/') {
                        let Some(ip) = parse_ipv4(&val[..slash]) else {
                            return simple_err(sys, prog, b"invalid IP address", 1);
                        };
                        let netlen = &val[slash + 1..];
                        let pfx_ok = !netlen.is_empty()
                            && netlen.iter().all(|b| b.is_ascii_digit())
                            && parse_pos_u64(netlen).is_some_and(|p| p <= 32);
                        if !pfx_ok {
                            let msg = format!(
                                "Wrong netmask length {}",
                                String::from_utf8_lossy(netlen)
                            );
                            return simple_err(sys, prog, msg.as_bytes(), 1);
                        }
                        let pfx = parse_pos_u64(netlen).unwrap_or(32);
                        let mask_u32 = if pfx == 0 { 0u32 } else { (!0u32) << (32 - pfx) };
                        set_ipv4 = Some(ip);
                        set_mask = Some(mask_u32.to_be_bytes());
                    } else {
                        let Some(ip) = parse_ipv4(val) else {
                            return simple_err(sys, prog, b"invalid IP address", 1);
                        };
                        set_ipv4 = Some(ip);
                    }
                }
            }
            b"m" | b"netmask" => {
                if let Some(val) = v {
                    let Some(mask) = parse_ipv4(val) else {
                        return simple_err(sys, prog, b"invalid netmask", 1);
                    };
                    set_mask = Some(mask);
                }
            }
            b"M" | b"mtu" => {
                if let Some(val) = v {
                    let Some(mtu) = parse_pos_u64(val) else {
                        return simple_err(sys, prog, b"invalid MTU value", 1);
                    };
                    set_mtu = Some(mtu as i32);
                }
            }
            b"F" | b"flags" => {
                if let Some(val) = v {
                    let (sb, cb) = parse_flag_list(val);
                    set_bits |= sb;
                    clr_bits |= cb;
                    has_flags = true;
                }
            }
            _ => {}
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum IfconfigFormat {
        DefaultNetTools,
        Netstat,
        Gnu,
        GnuOneEntry,
        Unix,
        Osf,
        Check,
    }

    let mut out_fmt = if short_fmt {
        IfconfigFormat::Netstat
    } else {
        IfconfigFormat::DefaultNetTools
    };
    if let Some(ref fmt) = format_arg {
        match fmt.as_slice() {
            b"help" => {
                write_stream(
                    sys,
                    false,
                    b"Known formats: check, check-existence, default, gnu, gnu-one-entry, net-tools, netstat, unix, osf\n",
                );
                return 0;
            }
            b"check" | b"check-existence" => out_fmt = IfconfigFormat::Check,
            b"default" | b"net-tools" => out_fmt = IfconfigFormat::DefaultNetTools,
            b"netstat" => out_fmt = IfconfigFormat::Netstat,
            b"gnu" => out_fmt = IfconfigFormat::Gnu,
            b"gnu-one-entry" => out_fmt = IfconfigFormat::GnuOneEntry,
            b"unix" => out_fmt = IfconfigFormat::Unix,
            b"osf" => out_fmt = IfconfigFormat::Osf,
            other => {
                let msg = format!("unknown output format `{}`", String::from_utf8_lossy(other));
                return simple_err(sys, prog, msg.as_bytes(), 1);
            }
        }
    }

    let mut pos_idx = 0usize;
    if cfg_iface.is_none() && !pos.is_empty() {
        cfg_iface = Some(pos[0].clone());
        pos_idx = 1;
    }
    while pos_idx < pos.len() {
        let tok = pos[pos_idx].as_slice();
        match tok {
            b"up" => {
                set_bits |= IFF_UP | IFF_RUNNING;
                has_flags = true;
            }
            b"down" => {
                clr_bits |= IFF_UP;
                has_flags = true;
            }
            b"mtu" => {
                if pos_idx + 1 >= pos.len() {
                    return simple_err(sys, prog, b"mtu requires an argument", 1);
                }
                pos_idx += 1;
                let Some(mtu) = parse_pos_u64(&pos[pos_idx]) else {
                    return simple_err(sys, prog, b"invalid MTU value", 1);
                };
                set_mtu = Some(mtu as i32);
            }
            b"netmask" => {
                if pos_idx + 1 >= pos.len() {
                    return simple_err(sys, prog, b"netmask requires an argument", 1);
                }
                pos_idx += 1;
                let Some(mask) = parse_ipv4(&pos[pos_idx]) else {
                    return simple_err(sys, prog, b"invalid netmask", 1);
                };
                set_mask = Some(mask);
            }
            b"broadcast" | b"brdaddr" | b"dstaddr" | b"peer" | b"metric" | b"txqlen" => {
                if pos_idx + 1 >= pos.len() {
                    return simple_err(sys, prog, b"missing option argument", 1);
                }
                pos_idx += 1;
            }
            other => {
                if let Some((ip, m)) = parse_cidr_or_ipv4(other) {
                    set_ipv4 = Some(ip);
                    if let Some(mask) = m {
                        set_mask = Some(mask);
                    }
                } else {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(b"unknown argument `");
                    msg.extend_from_slice(other);
                    msg.push(b'\'');
                    return simple_err(sys, prog, &msg, 1);
                }
            }
        }
        pos_idx += 1;
    }

    let modifying = has_flags || set_mtu.is_some() || set_ipv4.is_some() || set_mask.is_some();
    if modifying {
        let Some(ref iface) = cfg_iface else {
            return simple_err(sys, prog, b"no interface specified", 1);
        };
        let flg_arg = if has_flags { Some((set_bits, clr_bits)) } else { None };
        if let Err(e) = sys.net_configure_iface(iface, flg_arg, set_mtu, set_ipv4, set_mask) {
            let mut msg = Vec::new();
            if e == 19 || e == 2 {
                msg.extend_from_slice(b"error: interface `");
                msg.extend_from_slice(iface);
                msg.extend_from_slice(b"' does not exist");
            } else {
                msg.extend_from_slice(b"error configuring interface `");
                msg.extend_from_slice(iface);
                msg.extend_from_slice(b"'");
            }
            return simple_err(sys, prog, &msg, 1);
        }
        if verbose {
            let mut msg = String::new();
            let _ = writeln!(msg, "configured {}", String::from_utf8_lossy(iface));
            write_stream(sys, false, msg.as_bytes());
        }
        if format_arg.is_none() && !short_fmt && !list_only {
            return 0;
        }
    }

    let net_dev = parse_proc_net_dev(sys);
    let mut ifaces: Vec<IfaceInfo> = match sys.net_list_ifaces() {
        Ok(list) => list,
        Err(_) => {
            let mut synth = Vec::new();
            for name in net_dev.keys() {
                let mut mtu_path = b"/sys/class/net/".to_vec();
                mtu_path.extend_from_slice(name);
                mtu_path.extend_from_slice(b"/mtu");
                let mtu = sys
                    .read_file(&mtu_path)
                    .ok()
                    .and_then(|d| parse_pos_u64(d.trim_ascii()))
                    .unwrap_or(1500) as i32;
                synth.push(IfaceInfo {
                    name: name.clone(),
                    index: 0,
                    flags: IFF_UP | IFF_RUNNING,
                    mtu,
                    hwaddr: [0; 6],
                    ipv4: None,
                    netmask: None,
                    broadcast: None,
                });
            }
            synth
        }
    };

    if let Some(ref target) = cfg_iface {
        ifaces.retain(|i| i.name.as_slice() == target.as_slice());
        if ifaces.is_empty() {
            let mut p = b"/sys/class/net/".to_vec();
            p.extend_from_slice(target);
            if sys.stat(&p, true).is_err() {
                let mut msg = Vec::new();
                msg.extend_from_slice(b"error: interface `");
                msg.extend_from_slice(target);
                msg.extend_from_slice(b"' does not exist");
                return simple_err(sys, prog, &msg, 1);
            }
            return 0;
        }
    } else if !show_all && !list_only {
        ifaces.retain(|i| (i.flags & IFF_UP) != 0);
    }

    if list_only {
        let mut line = Vec::new();
        for (idx, iface) in ifaces.iter().enumerate() {
            if idx > 0 {
                line.push(b' ');
            }
            line.extend_from_slice(&iface.name);
        }
        line.push(b'\n');
        write_stream(sys, false, &line);
        return 0;
    }

    match out_fmt {
        IfconfigFormat::Check => {
            return 0;
        }
        IfconfigFormat::Netstat => {
            let mut out = String::from(
                "Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n",
            );
            for iface in &ifaces {
                let st = net_dev.get(&iface.name).cloned().unwrap_or_default();
                let name = String::from_utf8_lossy(&iface.name);
                let flg = format_iface_flags_short(iface.flags);
                let _ = writeln!(
                    out,
                    "{:<8} {:5} {:8} {:6} {:6} {:6} {:8} {:6} {:6} {:6} {}",
                    name,
                    iface.mtu,
                    st.rx_packets,
                    st.rx_errs,
                    st.rx_drop,
                    st.rx_fifo,
                    st.tx_packets,
                    st.tx_errs,
                    st.tx_drop,
                    st.tx_fifo,
                    flg
                );
            }
            write_stream(sys, false, out.as_bytes());
            return 0;
        }
        IfconfigFormat::Gnu | IfconfigFormat::GnuOneEntry => {
            let mut out = String::new();
            for (idx, iface) in ifaces.iter().enumerate() {
                if out_fmt == IfconfigFormat::Gnu && idx > 0 {
                    out.push('\n');
                }
                let name = String::from_utf8_lossy(&iface.name);
                let _ = writeln!(out, "{name} ({}):", iface.index);
                if let Some(ip) = iface.ipv4 {
                    let ip_s = String::from_utf8_lossy(&format_ipv4(ip)).into_owned();
                    let _ = writeln!(out, "  inet address  {ip_s}");
                }
                if let Some(mask) = iface.netmask {
                    let m_s = String::from_utf8_lossy(&format_ipv4(mask)).into_owned();
                    let _ = writeln!(out, "  netmask       {m_s}");
                }
                if let Some(bcast) = iface.broadcast {
                    let b_s = String::from_utf8_lossy(&format_ipv4(bcast)).into_owned();
                    let _ = writeln!(out, "  broadcast     {b_s}");
                }
                let flg_s = format_iface_flags_long(iface.flags);
                let _ = writeln!(out, "  flags         {flg_s}");
                let _ = writeln!(out, "  mtu           {}", iface.mtu);
            }
            write_stream(sys, false, out.as_bytes());
            return 0;
        }
        IfconfigFormat::Unix | IfconfigFormat::Osf => {
            let mut out = String::new();
            for iface in &ifaces {
                let name = String::from_utf8_lossy(&iface.name);
                let comma_flags = format_iface_flags_long(iface.flags).replace(' ', ",");
                if out_fmt == IfconfigFormat::Unix {
                    let _ = writeln!(
                        out,
                        "{name}: flags={:x}<{comma_flags}> mtu {}",
                        iface.flags as u16, iface.mtu
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "{name}: flags={:x}<{comma_flags}>",
                        iface.flags as u16
                    );
                }
                if let Some(ip) = iface.ipv4 {
                    let ip_s = String::from_utf8_lossy(&format_ipv4(ip)).into_owned();
                    let _ = write!(out, "\tinet {ip_s}");
                    if let Some(mask) = iface.netmask {
                        let m_hex = u32::from_be_bytes(mask);
                        if out_fmt == IfconfigFormat::Unix {
                            let _ = write!(out, " netmask 0x{m_hex:08x}");
                        } else {
                            let _ = write!(out, " netmask {m_hex:08x}");
                        }
                    }
                    if let Some(bcast) = iface.broadcast {
                        let b_s = String::from_utf8_lossy(&format_ipv4(bcast)).into_owned();
                        let _ = write!(out, " broadcast {b_s}");
                    }
                    if out_fmt == IfconfigFormat::Osf {
                        let _ = write!(out, " ipmtu {}", iface.mtu);
                    }
                    out.push('\n');
                }
            }
            write_stream(sys, false, out.as_bytes());
            return 0;
        }
        IfconfigFormat::DefaultNetTools => {}
    }

    let mut out = String::new();
    for (idx, iface) in ifaces.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let name = String::from_utf8_lossy(&iface.name);
        let is_lo = (iface.flags & IFF_LOOPBACK) != 0 || iface.name == b"lo";
        let encap = if is_lo { "Local Loopback" } else { "Ethernet" };
        if is_lo || iface.hwaddr == [0; 6] {
            let _ = writeln!(out, "{name:<9} Link encap:{encap}");
        } else {
            let h = iface.hwaddr;
            let _ = writeln!(
                out,
                "{name:<9} Link encap:{encap}  HWaddr {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                h[0], h[1], h[2], h[3], h[4], h[5]
            );
        }
        if let Some(ip) = iface.ipv4 {
            let ip_s = String::from_utf8_lossy(&format_ipv4(ip)).into_owned();
            let _ = write!(out, "          inet addr:{ip_s}");
            if let Some(bcast) = iface.broadcast {
                let b_s = String::from_utf8_lossy(&format_ipv4(bcast)).into_owned();
                let _ = write!(out, "  Bcast:{b_s}");
            }
            if let Some(mask) = iface.netmask {
                let m_s = String::from_utf8_lossy(&format_ipv4(mask)).into_owned();
                let _ = write!(out, "  Mask:{m_s}");
            }
            out.push('\n');
        }
        let flg_s = format_iface_flags_long(iface.flags);
        let _ = writeln!(out, "          {flg_s}  MTU:{}  Metric:1", iface.mtu);
        if let Some(st) = net_dev.get(&iface.name) {
            let _ = writeln!(
                out,
                "          RX packets:{} errors:{} dropped:{} overruns:{} frame:{}",
                st.rx_packets, st.rx_errs, st.rx_drop, st.rx_fifo, st.rx_frame
            );
            let _ = writeln!(
                out,
                "          TX packets:{} errors:{} dropped:{} overruns:{} carrier:{}",
                st.tx_packets, st.tx_errs, st.tx_drop, st.tx_fifo, st.tx_carrier
            );
            let _ = writeln!(out, "          collisions:{} txqueuelen:1000", st.tx_colls);
            let _ = writeln!(
                out,
                "          RX bytes:{}  TX bytes:{}",
                st.rx_bytes, st.tx_bytes
            );
        }
    }
    write_stream(sys, false, out.as_bytes());
    0
}

// ============================================================================
// 3. ping, ping6 & traceroute
// ============================================================================

fn parse_pattern_hex(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let hi = match s[i] {
            b'0'..=b'9' => s[i] - b'0',
            b'a'..=b'f' => s[i] - b'a' + 10,
            b'A'..=b'F' => s[i] - b'A' + 10,
            _ => break,
        };
        if i + 1 < s.len() {
            let lo = match s[i + 1] {
                b'0'..=b'9' => s[i + 1] - b'0',
                b'a'..=b'f' => s[i + 1] - b'a' + 10,
                b'A'..=b'F' => s[i + 1] - b'A' + 10,
                _ => {
                    out.push(hi);
                    break;
                }
            };
            out.push((hi << 4) | lo);
            i += 2;
        } else {
            out.push(hi);
            break;
        }
    }
    out
}

fn parse_interval_ms(v: &[u8]) -> Option<u64> {
    let s = core::str::from_utf8(v).ok()?;
    if let Some((whole, frac)) = s.split_once('.') {
        let w: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
        let mut f_ms = 0u64;
        let mut mult = 100u64;
        for b in frac.bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            if mult > 0 {
                f_ms += (b - b'0') as u64 * mult;
                mult /= 10;
            }
        }
        Some(w.saturating_mul(1000).saturating_add(f_ms))
    } else {
        s.parse::<u64>().ok().map(|sec| sec.saturating_mul(1000))
    }
}

fn open_icmp_socket(sys: &mut dyn Sys, is_v6: bool) -> Result<(i32, bool), i32> {
    let (domain, proto) = if is_v6 {
        (AF_INET6, IPPROTO_ICMPV6)
    } else {
        (AF_INET, IPPROTO_ICMP)
    };
    if let Ok(fd) = sys.net_socket(domain, SOCK_DGRAM, proto) {
        return Ok((fd, false));
    }
    let fd = sys.net_socket(domain, SOCK_RAW, proto)?;
    Ok((fd, true))
}

fn open_icmp_socket_raw_first(sys: &mut dyn Sys, is_v6: bool) -> Result<(i32, bool), i32> {
    let (domain, proto) = if is_v6 {
        (AF_INET6, IPPROTO_ICMPV6)
    } else {
        (AF_INET, IPPROTO_ICMP)
    };
    if let Ok(fd) = sys.net_socket(domain, SOCK_RAW, proto) {
        return Ok((fd, true));
    }
    let fd = sys.net_socket(domain, SOCK_DGRAM, proto)?;
    Ok((fd, false))
}

fn extract_icmp_reply_v4<'a>(pkt: &'a [u8], is_raw: bool) -> Option<(&'a [u8], u8)> {
    if is_raw || (pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 1) {
        if pkt.len() < 20 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 8 {
            return None;
        }
        let ttl = pkt[8];
        return Some((&pkt[ihl..], ttl));
    }
    if pkt.len() >= 8 {
        return Some((pkt, 64));
    }
    None
}

fn applet_ping_impl(
    canon: &[u8],
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut count: Option<u64> = None;
    let mut interval_ms: u64 = 1000;
    let mut linger_ms: u32 = 1000;
    let mut deadline_sec: Option<u64> = None;
    let mut data_size: usize = 56;
    let mut ttl_opt: Option<i32> = None;
    let mut quiet = false;
    let mut numeric = false;
    let mut verbose = false;
    let mut flood = false;
    let mut family_pref: u8 = if canon == b"ping6" { 6 } else { 0 };
    let mut pkt_type: u8 = 8;
    let mut pattern: Vec<u8> = Vec::new();
    let mut preload: u64 = 0;

    for (k, v) in opts {
        match k.as_slice() {
            b"4" | b"ipv4" => family_pref = 4,
            b"6" | b"ipv6" => family_pref = 6,
            b"q" | b"quiet" => quiet = true,
            b"n" | b"numeric" => numeric = true,
            b"v" | b"verbose" => verbose = true,
            b"f" | b"flood" => flood = true,
            b"echo" => pkt_type = 8,
            b"timestamp" => pkt_type = 13,
            b"address" | b"mask" => pkt_type = 17,
            b"c" | b"count" => {
                if let Some(val) = v {
                    match parse_pos_u64(val) {
                        Some(n) => count = Some(n),
                        None => {
                            let s = String::from_utf8_lossy(val);
                            let msg = format!("invalid value (`{s}' near `{s}')");
                            return simple_err(sys, prog, msg.as_bytes(), 1);
                        }
                    }
                }
            }
            b"i" | b"interval" => {
                if let Some(val) = v {
                    if let Some(ms) = parse_interval_ms(val) {
                        interval_ms = ms.max(1);
                    }
                }
            }
            b"W" | b"linger" => {
                if let Some(val) = v {
                    if let Some(s) = parse_pos_u64(val) {
                        linger_ms = (s.min(600) * 1000) as u32;
                    }
                }
            }
            b"w" | b"timeout" => {
                if let Some(val) = v {
                    deadline_sec = parse_pos_u64(val);
                }
            }
            b"s" | b"size" => {
                if let Some(val) = v {
                    if let Some(s) = parse_pos_u64(val) {
                        data_size = (s as usize).min(65000);
                    }
                }
            }
            b"ttl" | b"hoplimit" => {
                if let Some(val) = v {
                    match parse_pos_u64(val) {
                        Some(n) if (1..=255).contains(&n) => ttl_opt = Some(n as i32),
                        _ => {
                            let s = String::from_utf8_lossy(val);
                            let msg = format!("invalid value (`{s}' near `{s}')");
                            return simple_err(sys, prog, msg.as_bytes(), 1);
                        }
                    }
                }
            }
            b"T" | b"tos" => {
                if canon == b"ping6" && k.as_slice() == b"T" {
                    if let Some(val) = v {
                        if parse_pos_u64(val).is_none() {
                            let s = String::from_utf8_lossy(val);
                            let msg = format!("invalid value (`{s}' near `{s}')");
                            return simple_err(sys, prog, msg.as_bytes(), 1);
                        }
                    }
                }
            }
            b"t" | b"type" => {
                if canon == b"ping" {
                    if let Some(val) = v {
                        match val.as_slice() {
                            b"echo" => pkt_type = 8,
                            b"timestamp" => pkt_type = 13,
                            b"address" | b"mask" => pkt_type = 17,
                            b"router" => pkt_type = 10,
                            _ => {
                                let mut msg = Vec::new();
                                msg.extend_from_slice(b"unsupported packet type: ");
                                msg.extend_from_slice(val);
                                return simple_err(sys, prog, &msg, 1);
                            }
                        }
                    }
                } else if let Some(val) = v {
                    if let Some(n) = parse_pos_u64(val).filter(|&n| (1..=255).contains(&n)) {
                        ttl_opt = Some(n as i32);
                    }
                }
            }
            b"p" | b"pattern" => {
                if let Some(val) = v {
                    pattern = parse_pattern_hex(val);
                }
            }
            b"l" | b"preload" => {
                if let Some(val) = v {
                    preload = parse_pos_u64(val).unwrap_or(0);
                }
            }
            _ => {}
        }
    }

    if pos.is_empty() {
        return argp_err(sys, prog, b"missing host operand");
    }

    let host = &pos[0];
    let addrs = match resolve_host_addrs(sys, host, family_pref) {
        Ok(a) if !a.is_empty() => a,
        _ => {
            return simple_err(sys, prog, b"unknown host", 1);
        }
    };
    let target_ip = addrs[0];
    let is_v6 = matches!(target_ip, IpAddr::V6(_));
    let (fd, is_raw) = match open_icmp_socket(sys, is_v6) {
        Ok(s) => s,
        Err(e) => {
            return simple_err(sys, prog, b"Lacking privilege for icmp socket", e.max(1));
        }
    };
    if let Some(ttl) = ttl_opt {
        let _ = sys.net_set_ttl_hops(fd, is_v6, ttl);
    }
    let _ = sys.net_set_timeout_ms(fd, linger_ms, linger_ms);

    let host_str = String::from_utf8_lossy(host);
    let ip_str = String::from_utf8_lossy(&format_ip_addr(target_ip)).into_owned();
    let hdr = format!("PING {host_str} ({ip_str}): {data_size} data bytes\n");
    write_stream(sys, false, hdr.as_bytes());

    let ident = (sys.getpid() as u16) ^ 0x5A3C;
    let total_count = count.unwrap_or(4);
    let start_ns = monotonic_ns(sys);
    let mut tx_cnt = 0u64;
    let mut rx_cnt = 0u64;
    let mut min_us = u64::MAX;
    let mut max_us = 0u64;
    let mut sum_us = 0u128;
    let mut sum_sq_us = 0u128;
    let _ = numeric;
    let _ = verbose;

    for seq in 0..total_count {
        if let Some(dl) = deadline_sec {
            if monotonic_ns(sys).saturating_sub(start_ns) >= (dl as u128) * 1_000_000_000 {
                break;
            }
        }
        let effective_type = if is_v6 { 128 } else { pkt_type };
        let payload_len = if !is_v6 && effective_type == 13 {
            12
        } else if !is_v6 && effective_type == 17 {
            4
        } else {
            data_size
        };
        let mut pkt = vec![0u8; 8 + payload_len];
        pkt[0] = effective_type;
        pkt[1] = 0;
        pkt[4..6].copy_from_slice(&ident.to_be_bytes());
        pkt[6..8].copy_from_slice(&(seq as u16).to_be_bytes());
        if !pattern.is_empty() {
            for (idx, b) in pkt[8..].iter_mut().enumerate() {
                *b = pattern[idx % pattern.len()];
            }
        } else {
            for (idx, b) in pkt[8..].iter_mut().enumerate() {
                *b = idx as u8;
            }
        }
        let t0 = monotonic_ns(sys);
        if payload_len >= 8 && effective_type == 8 || effective_type == 128 {
            if payload_len >= 8 {
                pkt[8..16].copy_from_slice(&(t0 as u64).to_be_bytes());
            }
        }
        if !is_v6 {
            let csum = inet_checksum(&pkt);
            pkt[2..4].copy_from_slice(&csum.to_be_bytes());
        }

        let send_res = match target_ip {
            IpAddr::V4(ip) => sys.net_sendto_v4(fd, &pkt, 0, SockAddrIn4 { ip, port: 0 }),
            IpAddr::V6(ip) => sys.net_sendto_v6(
                fd,
                &pkt,
                0,
                SockAddrIn6 {
                    ip,
                    port: 0,
                    flowinfo: 0,
                    scope_id: 0,
                },
            ),
        };
        if send_res.is_ok() {
            tx_cnt += 1;
        } else {
            break;
        }

        let mut rbuf = [0u8; 2048];
        let wait_deadline = monotonic_ns(sys).saturating_add((linger_ms as u128) * 1_000_000);
        loop {
            let now = monotonic_ns(sys);
            if now >= wait_deadline {
                break;
            }
            let rem_ms = ((wait_deadline - now) / 1_000_000).max(1) as u32;
            let Ok((rn, peer_ip, _)) = sys.net_recvfrom(fd, &mut rbuf, 0, rem_ms) else {
                break;
            };
            let t1 = monotonic_ns(sys);
            let rtt_us = ((t1.saturating_sub(t0)) / 1000) as u64;
            if is_v6 {
                if rn >= 8 && rbuf[0] == 129 {
                    let rseq = u16::from_be_bytes([rbuf[6], rbuf[7]]);
                    if rseq == seq as u16 {
                        rx_cnt += 1;
                        min_us = min_us.min(rtt_us);
                        max_us = max_us.max(rtt_us);
                        sum_us += rtt_us as u128;
                        sum_sq_us += (rtt_us as u128) * (rtt_us as u128);
                        if !quiet {
                            let peer_s = if peer_ip.len() >= 16 {
                                let mut a = [0u8; 16];
                                a.copy_from_slice(&peer_ip[..16]);
                                String::from_utf8_lossy(&format_ipv6(a)).into_owned()
                            } else {
                                ip_str.clone()
                            };
                            let line = format!(
                                "{rn} bytes from {peer_s}: icmp_seq={seq} time={}.{:03} ms\n",
                                rtt_us / 1000,
                                rtt_us % 1000
                            );
                            write_stream(sys, false, line.as_bytes());
                        }
                        break;
                    }
                }
            } else if let Some((icmp, ttl)) = extract_icmp_reply_v4(&rbuf[..rn], is_raw) {
                let want_type = match effective_type {
                    13 => 14,
                    17 => 18,
                    _ => 0,
                };
                if icmp.len() >= 8 && icmp[0] == want_type {
                    let rid = u16::from_be_bytes([icmp[4], icmp[5]]);
                    let rseq = u16::from_be_bytes([icmp[6], icmp[7]]);
                    if (!is_raw || rid == ident) && rseq == seq as u16 {
                        rx_cnt += 1;
                        min_us = min_us.min(rtt_us);
                        max_us = max_us.max(rtt_us);
                        sum_us += rtt_us as u128;
                        sum_sq_us += (rtt_us as u128) * (rtt_us as u128);
                        if !quiet {
                            let peer_s = if peer_ip.len() >= 4 {
                                String::from_utf8_lossy(&format_ipv4([
                                    peer_ip[0], peer_ip[1], peer_ip[2], peer_ip[3],
                                ]))
                                .into_owned()
                            } else {
                                ip_str.clone()
                            };
                            let line = format!(
                                "{} bytes from {peer_s}: icmp_seq={seq} ttl={ttl} time={}.{:03} ms\n",
                                icmp.len(),
                                rtt_us / 1000,
                                rtt_us % 1000
                            );
                            write_stream(sys, false, line.as_bytes());
                        }
                        break;
                    }
                }
            }
        }
        if !flood && seq + 1 < total_count && seq >= preload {
            sleep_ms(sys, interval_ms);
        }
    }

    let _ = sys.close_fd(fd);
    let loss_pct = if tx_cnt == 0 {
        0
    } else {
        ((tx_cnt.saturating_sub(rx_cnt)) * 100) / tx_cnt
    };
    let mut stats = format!(
        "--- {host_str} ping statistics ---\n{tx_cnt} packets transmitted, {rx_cnt} packets received, {loss_pct}% packet loss\n"
    );
    if rx_cnt > 0 {
        let avg_us = (sum_us / (rx_cnt as u128)) as u64;
        let mean_sq = sum_sq_us / (rx_cnt as u128);
        let var = mean_sq.saturating_sub((avg_us as u128) * (avg_us as u128));
        let mdev_us = isqrt_u128(var) as u64;
        let _ = writeln!(
            stats,
            "round-trip min/avg/max/mdev = {}.{:03}/{}.{:03}/{}.{:03}/{}.{:03} ms",
            min_us / 1000,
            min_us % 1000,
            avg_us / 1000,
            avg_us % 1000,
            max_us / 1000,
            max_us % 1000,
            mdev_us / 1000,
            mdev_us % 1000
        );
    }
    write_stream(sys, false, stats.as_bytes());
    if rx_cnt > 0 || total_count == 0 { 0 } else { 1 }
}

fn applet_traceroute(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut first_hop = 1u64;
    let mut max_hop = 64u64;
    let mut tries = 3u64;
    let mut wait_secs = 3u64;
    let mut base_port = 33434u16;
    let mut use_icmp = false;
    let mut resolve_names = false;

    for (k, v) in opts {
        match k.as_slice() {
            b"I" | b"icmp" => use_icmp = true,
            b"n" => resolve_names = false,
            b"resolve-hostnames" => resolve_names = true,
            b"f" | b"first-hop" => {
                if let Some(val) = v {
                    if let Some(n) = parse_pos_u64(val).filter(|&n| (1..=255).contains(&n)) {
                        first_hop = n;
                    }
                }
            }
            b"m" | b"max-hop" => {
                if let Some(val) = v {
                    match parse_pos_u64(val).filter(|&n| (1..=255).contains(&n)) {
                        Some(n) => max_hop = n,
                        None => {
                            let msg = format!(
                                "invalid hops value `{}'",
                                String::from_utf8_lossy(val)
                            );
                            return simple_err(sys, prog, msg.as_bytes(), 1);
                        }
                    }
                }
            }
            b"M" | b"type" => {
                if let Some(val) = v {
                    match val.as_slice() {
                        b"icmp" => use_icmp = true,
                        b"udp" => use_icmp = false,
                        _ => return argp_err(sys, prog, b"invalid method"),
                    }
                }
            }
            b"p" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_nz_port_u16(val) {
                        base_port = p;
                    }
                }
            }
            b"q" | b"tries" => {
                if let Some(val) = v {
                    if let Some(n) = parse_pos_u64(val).filter(|&n| (1..=10).contains(&n)) {
                        tries = n;
                    }
                }
            }
            b"w" | b"wait" => {
                if let Some(val) = v {
                    if let Some(n) = parse_pos_u64(val).filter(|&n| n <= 60) {
                        wait_secs = n;
                    }
                }
            }
            _ => {}
        }
    }

    if pos.is_empty() {
        return argp_err(sys, prog, b"missing host operand");
    }

    let host = &pos[0];
    let addrs = match resolve_host_addrs(sys, host, 0) {
        Ok(a) if !a.is_empty() => a,
        _ => return simple_err(sys, prog, b"unknown host", 1),
    };
    let target = addrs[0];
    let is_v6 = matches!(target, IpAddr::V6(_));
    let (recv_fd, recv_raw) = match open_icmp_socket_raw_first(sys, is_v6) {
        Ok(s) => s,
        Err(e) => return simple_err(sys, prog, b"cannot open ICMP socket", e.max(1)),
    };
    let probe_fd = if use_icmp {
        recv_fd
    } else {
        let dom = if is_v6 { AF_INET6 } else { AF_INET };
        match sys.net_socket(dom, SOCK_DGRAM, 0) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = sys.close_fd(recv_fd);
                return simple_err(sys, prog, b"cannot open UDP socket", e.max(1));
            }
        }
    };

    let host_s = String::from_utf8_lossy(host);
    let ip_s = String::from_utf8_lossy(&format_ip_addr(target)).into_owned();
    let hdr = format!("traceroute to {host_s} ({ip_s}), {max_hop} hops max, 60 byte packets\n");
    write_stream(sys, false, hdr.as_bytes());

    let ident = (sys.getpid() as u16) ^ 0x7711;
    let mut seq = 0u16;
    let wait_ms = (wait_secs * 1000).max(100) as u32;

    for ttl in first_hop..=max_hop {
        let _ = sys.net_set_ttl_hops(probe_fd, is_v6, ttl as i32);
        let mut line = format!("{ttl:2}");
        let mut last_peer: Option<Vec<u8>> = None;
        let mut reached = false;

        for _ in 0..tries {
            seq = seq.wrapping_add(1);
            let dst_port = base_port.wrapping_add(seq);
            let t0 = monotonic_ns(sys);
            let send_ok = if use_icmp {
                let mut pkt = vec![0u8; 32];
                pkt[0] = if is_v6 { 128 } else { 8 };
                pkt[4..6].copy_from_slice(&ident.to_be_bytes());
                pkt[6..8].copy_from_slice(&seq.to_be_bytes());
                if !is_v6 {
                    let c = inet_checksum(&pkt);
                    pkt[2..4].copy_from_slice(&c.to_be_bytes());
                }
                match target {
                    IpAddr::V4(ip) => sys.net_sendto_v4(probe_fd, &pkt, 0, SockAddrIn4 { ip, port: 0 }),
                    IpAddr::V6(ip) => sys.net_sendto_v6(
                        probe_fd,
                        &pkt,
                        0,
                        SockAddrIn6 {
                            ip,
                            port: 0,
                            flowinfo: 0,
                            scope_id: 0,
                        },
                    ),
                }
            } else {
                let payload = [0u8; 32];
                match target {
                    IpAddr::V4(ip) => {
                        sys.net_sendto_v4(probe_fd, &payload, 0, SockAddrIn4 { ip, port: dst_port })
                    }
                    IpAddr::V6(ip) => sys.net_sendto_v6(
                        probe_fd,
                        &payload,
                        0,
                        SockAddrIn6 {
                            ip,
                            port: dst_port,
                            flowinfo: 0,
                            scope_id: 0,
                        },
                    ),
                }
            };
            if send_ok.is_err() {
                line.push_str("  *");
                continue;
            }

            let mut rbuf = [0u8; 2048];
            let mut got = None;
            let deadline = monotonic_ns(sys).saturating_add((wait_ms as u128) * 1_000_000);
            for _attempt in 0..64 {
                let now = monotonic_ns(sys);
                if now >= deadline {
                    break;
                }
                let rem = ((deadline - now) / 1_000_000).max(1) as u32;
                let Ok((rn, peer_ip, _)) = sys.net_recvfrom(recv_fd, &mut rbuf, 0, rem) else {
                    break;
                };
                let t1 = monotonic_ns(sys);
                let rtt_us = ((t1.saturating_sub(t0)) / 1000) as u64;
                if is_v6 {
                    if rn >= 8 {
                        let t = rbuf[0];
                        if t == 3 || t == 1 || t == 129 {
                            if t == 1 || t == 129 {
                                reached = true;
                            }
                            got = Some((peer_ip, rtt_us));
                            break;
                        }
                    }
                } else if let Some((icmp, _)) = extract_icmp_reply_v4(&rbuf[..rn], recv_raw) {
                    if icmp.len() >= 8 {
                        let t = icmp[0];
                        let c = icmp[1];
                        if t == 11 {
                            got = Some((peer_ip, rtt_us));
                            break;
                        }
                        if t == 3 && (c == 3 || c == 0 || c == 1) {
                            reached = true;
                            got = Some((peer_ip, rtt_us));
                            break;
                        }
                        if t == 0 && use_icmp {
                            let seq_match = icmp[6..8] == seq.to_be_bytes();
                            let id_match = !recv_raw || icmp[4..6] == ident.to_be_bytes();
                            if seq_match && id_match {
                                reached = true;
                                got = Some((peer_ip, rtt_us));
                                break;
                            }
                        }
                    }
                }
            }

            if let Some((peer_ip, rtt_us)) = got {
                let peer_addr = if !is_v6 && peer_ip.len() >= 4 {
                    Some(IpAddr::V4([peer_ip[0], peer_ip[1], peer_ip[2], peer_ip[3]]))
                } else if is_v6 && peer_ip.len() >= 16 {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&peer_ip[..16]);
                    Some(IpAddr::V6(a))
                } else {
                    None
                };
                let disp = peer_addr.map(format_ip_addr).unwrap_or_else(|| ip_s.as_bytes().to_vec());
                if last_peer.as_ref() != Some(&disp) {
                    let ds = String::from_utf8_lossy(&disp);
                    if resolve_names {
                        if let Some(ip_a) = peer_addr {
                            if let Some(hn) = reverse_lookup_ip(sys, ip_a) {
                                let _ = write!(line, "  {} ({ds})", String::from_utf8_lossy(&hn));
                            } else {
                                let _ = write!(line, "  {ds} ({ds})");
                            }
                        } else {
                            let _ = write!(line, "  {ds}");
                        }
                    } else {
                        let _ = write!(line, "  {ds}");
                    }
                    last_peer = Some(disp);
                }
                let _ = write!(line, "  {}.{:03} ms", rtt_us / 1000, rtt_us % 1000);
            } else {
                line.push_str("  *");
            }
        }
        line.push('\n');
        write_stream(sys, false, line.as_bytes());
        if reached {
            break;
        }
    }

    if probe_fd != recv_fd {
        let _ = sys.close_fd(probe_fd);
    }
    let _ = sys.close_fd(recv_fd);
    0
}

// ============================================================================
// 4. whois (RFC 3912)
// ============================================================================

fn extract_whois_referral(resp: &[u8]) -> Option<Vec<u8>> {
    for raw_line in resp.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line).trim_ascii();
        for prefix in [
            b"refer:".as_slice(),
            b"whois:".as_slice(),
            b"whois server:".as_slice(),
            b"registrar whois server:".as_slice(),
        ] {
            if line.len() > prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(prefix) {
                let val = line[prefix.len()..].trim_ascii();
                let host = val.split(|b| b.is_ascii_whitespace() || *b == b'/').next()?;
                if !host.is_empty() && !host.eq_ignore_ascii_case(b"none") {
                    return Some(host.to_vec());
                }
            }
        }
    }
    None
}

fn whois_query_server(sys: &mut dyn Sys, host: &[u8], port: u16, query: &[u8]) -> Result<Vec<u8>, i32> {
    let (fd, _) = tcp_connect_host(sys, host, port, 0, 5000)?;
    let mut req = query.to_vec();
    req.extend_from_slice(b"\r\n");
    if let Err(e) = sock_write_all(sys, fd, &req) {
        let _ = sys.close_fd(fd);
        return Err(e);
    }
    let _ = sys.net_shutdown(fd, SHUT_WR);
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match sock_read_with_timeout(sys, fd, &mut buf, 5000) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if is_timeout_err(e) => break,
            Err(e) => {
                let _ = sys.close_fd(fd);
                if !out.is_empty() {
                    return Ok(out);
                }
                return Err(e);
            }
        }
    }
    let _ = sys.close_fd(fd);
    Ok(out)
}

fn applet_whois(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    if pos.is_empty() {
        return simple_err(sys, prog, b"not enough arguments", 1);
    }
    let mut server: Option<Vec<u8>> = None;
    let mut port: u16 = 43;
    let mut force_iana = false;
    let mut no_refer = false;
    let mut hide_legal = false;
    let mut verbose = false;
    let mut rpsl_flags: Vec<Vec<u8>> = Vec::new();

    for (k, v) in opts {
        match k.as_slice() {
            b"h" | b"server" | b"host" => server = v.clone(),
            b"p" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_nz_port_u16(val) {
                        port = p;
                    } else {
                        return simple_err(sys, prog, b"invalid port number", 1);
                    }
                }
            }
            b"I" => force_iana = true,
            b"r" | b"R" | b"F" => no_refer = true,
            b"H" => hide_legal = true,
            b"V" | b"verbose" => verbose = true,
            b"a" | b"l" | b"L" | b"m" | b"M" | b"S" | b"x" => {
                let mut f = Vec::new();
                f.push(b'-');
                f.extend_from_slice(k);
                rpsl_flags.push(f);
            }
            b"g" | b"i" | b"q" | b"s" | b"t" | b"T" => {
                let mut f = Vec::new();
                f.push(b'-');
                f.extend_from_slice(k);
                if let Some(val) = v {
                    f.push(b' ');
                    f.extend_from_slice(val);
                }
                rpsl_flags.push(f);
            }
            _ => {}
        }
    }

    let mut query = Vec::new();
    for (idx, rf) in rpsl_flags.iter().enumerate() {
        if idx > 0 {
            query.push(b' ');
        }
        query.extend_from_slice(rf);
    }
    for obj in pos {
        if !query.is_empty() {
            query.push(b' ');
        }
        query.extend_from_slice(obj);
    }

    let mut cur_server = if let Some(s) = server {
        s
    } else if force_iana {
        b"whois.iana.org".to_vec()
    } else {
        b"whois.iana.org".to_vec()
    };

    let mut final_resp = Vec::new();
    for hop in 0..4 {
        if verbose {
            let msg = format!(
                "Using server {}.\nQuery string: \"{}\"\n\n",
                String::from_utf8_lossy(&cur_server),
                String::from_utf8_lossy(&query)
            );
            write_stream(sys, false, msg.as_bytes());
        }
        let resp = match whois_query_server(sys, &cur_server, port, &query) {
            Ok(r) => r,
            Err(e) => return simple_err(sys, prog, b"connect failed", e.max(1)),
        };
        final_resp = resp;
        if no_refer || hop == 3 {
            break;
        }
        if let Some(next_srv) = extract_whois_referral(&final_resp) {
            if !next_srv.eq_ignore_ascii_case(&cur_server) {
                cur_server = next_srv;
                continue;
            }
        }
        break;
    }

    if hide_legal {
        let mut filtered = Vec::new();
        for line in final_resp.split_inclusive(|&b| b == b'\n') {
            if !line.starts_with(b"% ") && !line.starts_with(b"# ") {
                filtered.extend_from_slice(line);
            }
        }
        write_stream(sys, false, &filtered);
    } else {
        write_stream(sys, false, &final_resp);
    }
    0
}

// ============================================================================
// 5. tftp & tftpd (RFC 1350)
// ============================================================================

fn encode_tftp_rq(op: u16, filename: &[u8], mode: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(4 + filename.len() + mode.len());
    pkt.extend_from_slice(&op.to_be_bytes());
    pkt.extend_from_slice(filename);
    pkt.push(0);
    pkt.extend_from_slice(mode);
    pkt.push(0);
    pkt
}

fn encode_tftp_ack(block: u16) -> [u8; 4] {
    let op = TFTP_ACK.to_be_bytes();
    let blk = block.to_be_bytes();
    [op[0], op[1], blk[0], blk[1]]
}

fn encode_tftp_err(code: u16, msg: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(5 + msg.len());
    pkt.extend_from_slice(&TFTP_ERROR.to_be_bytes());
    pkt.extend_from_slice(&code.to_be_bytes());
    pkt.extend_from_slice(msg);
    pkt.push(0);
    pkt
}

fn netascii_to_unix(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'\r' && i + 1 < data.len() {
            if data[i + 1] == b'\n' {
                out.push(b'\n');
                i += 2;
                continue;
            } else if data[i + 1] == 0 {
                out.push(b'\r');
                i += 2;
                continue;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

fn unix_to_netascii(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 16);
    for &b in data {
        match b {
            b'\n' => {
                out.push(b'\r');
                out.push(b'\n');
            }
            b'\r' => {
                out.push(b'\r');
                out.push(0);
            }
            _ => out.push(b),
        }
    }
    out
}

fn send_tftp_pkt(sys: &mut dyn Sys, fd: i32, pkt: &[u8], ip: IpAddr, port: u16) -> Result<usize, i32> {
    match ip {
        IpAddr::V4(v4) => sys.net_sendto_v4(fd, pkt, 0, SockAddrIn4 { ip: v4, port }),
        IpAddr::V6(v6) => sys.net_sendto_v6(
            fd,
            pkt,
            0,
            SockAddrIn6 {
                ip: v6,
                port,
                flowinfo: 0,
                scope_id: 0,
            },
        ),
    }
}

fn ip_from_peer_bytes(peer: &[u8], default_ip: IpAddr) -> IpAddr {
    match default_ip {
        IpAddr::V4(_) if peer.len() >= 4 => IpAddr::V4([peer[0], peer[1], peer[2], peer[3]]),
        IpAddr::V6(_) if peer.len() >= 16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&peer[..16]);
            IpAddr::V6(a)
        }
        _ => default_ip,
    }
}

fn tftp_client_get(
    sys: &mut dyn Sys,
    host: &[u8],
    port: u16,
    remote: &[u8],
    local: &[u8],
    is_binary: bool,
    rexmt_sec: u64,
    total_timeout_sec: u64,
    verbose: bool,
) -> Result<usize, Vec<u8>> {
    let addrs = resolve_host_addrs(sys, host, 0).map_err(|_| b"unknown host".to_vec())?;
    let srv_ip = addrs[0];
    let dom = match srv_ip {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let fd = sys
        .net_socket(dom, SOCK_DGRAM, 0)
        .map_err(|_| b"socket failed".to_vec())?;
    let mode = if is_binary { b"octet".as_slice() } else { b"netascii".as_slice() };
    let rrq = encode_tftp_rq(TFTP_RRQ, remote, mode);

    let rexmt_ms = (rexmt_sec.max(1) * 1000) as u32;
    let max_tries = (total_timeout_sec / rexmt_sec.max(1)).max(1) as usize;
    let mut recv_buf = [0u8; 600];
    let mut data_out = Vec::new();
    let mut expected_block = 1u16;
    let mut server_tid_port: Option<u16> = None;
    let mut last_sent = rrq;
    let mut send_port = port;

    'outer: loop {
        let mut received = false;
        for _ in 0..max_tries {
            if send_tftp_pkt(sys, fd, &last_sent, srv_ip, send_port).is_err() {
                let _ = sys.close_fd(fd);
                return Err(b"sendto failed".to_vec());
            }
            let Ok((rn, peer_bytes, peer_port)) = sys.net_recvfrom(fd, &mut recv_buf, 0, rexmt_ms)
            else {
                continue;
            };
            if rn < 4 {
                continue;
            }
            let op = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
            match op {
                TFTP_DATA => {
                    let blk = u16::from_be_bytes([recv_buf[2], recv_buf[3]]);
                    let peer_ip = ip_from_peer_bytes(&peer_bytes, srv_ip);
                    let _ = peer_ip;
                    if server_tid_port.is_none() {
                        server_tid_port = Some(peer_port);
                        send_port = peer_port;
                    }
                    if blk == expected_block {
                        let chunk = &recv_buf[4..rn];
                        data_out.extend_from_slice(chunk);
                        let ack = encode_tftp_ack(blk);
                        last_sent = ack.to_vec();
                        let _ = send_tftp_pkt(sys, fd, &last_sent, srv_ip, send_port);
                        expected_block = expected_block.wrapping_add(1);
                        received = true;
                        if chunk.len() < 512 {
                            break 'outer;
                        }
                        break;
                    } else if blk == expected_block.wrapping_sub(1) {
                        let ack = encode_tftp_ack(blk);
                        let _ = send_tftp_pkt(sys, fd, &ack, srv_ip, send_port);
                    }
                }
                TFTP_ERROR => {
                    let msg_end = recv_buf[4..rn]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|p| 4 + p)
                        .unwrap_or(rn);
                    let mut em = b"Error code: ".to_vec();
                    em.extend_from_slice(&recv_buf[4..msg_end]);
                    let _ = sys.close_fd(fd);
                    return Err(em);
                }
                _ => {}
            }
        }
        if !received {
            let _ = sys.close_fd(fd);
            return Err(b"Transfer timed out.".to_vec());
        }
    }

    let _ = sys.close_fd(fd);
    let final_data = if is_binary {
        data_out
    } else {
        netascii_to_unix(&data_out)
    };
    let nbytes = final_data.len();
    write_file_all(sys, local, &final_data).map_err(|_| b"local write failed".to_vec())?;
    if verbose {
        let msg = format!(
            "Received {nbytes} bytes from {} to {}\n",
            String::from_utf8_lossy(remote),
            String::from_utf8_lossy(local)
        );
        write_stream(sys, false, msg.as_bytes());
    }
    Ok(nbytes)
}

fn tftp_client_put(
    sys: &mut dyn Sys,
    host: &[u8],
    port: u16,
    local: &[u8],
    remote: &[u8],
    is_binary: bool,
    rexmt_sec: u64,
    total_timeout_sec: u64,
    verbose: bool,
) -> Result<usize, Vec<u8>> {
    let raw = sys.read_file(local).map_err(|_| b"local read failed".to_vec())?;
    let payload = if is_binary { raw } else { unix_to_netascii(&raw) };
    let total_bytes = payload.len();

    let addrs = resolve_host_addrs(sys, host, 0).map_err(|_| b"unknown host".to_vec())?;
    let srv_ip = addrs[0];
    let dom = match srv_ip {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let fd = sys
        .net_socket(dom, SOCK_DGRAM, 0)
        .map_err(|_| b"socket failed".to_vec())?;
    let mode = if is_binary { b"octet".as_slice() } else { b"netascii".as_slice() };
    let wrq = encode_tftp_rq(TFTP_WRQ, remote, mode);

    let rexmt_ms = (rexmt_sec.max(1) * 1000) as u32;
    let max_tries = (total_timeout_sec / rexmt_sec.max(1)).max(1) as usize;
    let mut recv_buf = [0u8; 600];

    let mut tid_port = None;
    for _ in 0..max_tries {
        if send_tftp_pkt(sys, fd, &wrq, srv_ip, port).is_err() {
            let _ = sys.close_fd(fd);
            return Err(b"sendto failed".to_vec());
        }
        let Ok((rn, _, pport)) = sys.net_recvfrom(fd, &mut recv_buf, 0, rexmt_ms) else {
            continue;
        };
        if rn >= 4 {
            let op = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
            if op == TFTP_ACK && u16::from_be_bytes([recv_buf[2], recv_buf[3]]) == 0 {
                tid_port = Some(pport);
                break;
            }
            if op == TFTP_ERROR {
                let _ = sys.close_fd(fd);
                return Err(b"server returned error".to_vec());
            }
        }
    }
    let Some(send_port) = tid_port else {
        let _ = sys.close_fd(fd);
        return Err(b"Transfer timed out.".to_vec());
    };

    let mut offset = 0usize;
    let mut block = 1u16;
    loop {
        let end = (offset + 512).min(payload.len());
        let chunk = &payload[offset..end];
        let mut dpkt = Vec::with_capacity(4 + chunk.len());
        dpkt.extend_from_slice(&TFTP_DATA.to_be_bytes());
        dpkt.extend_from_slice(&block.to_be_bytes());
        dpkt.extend_from_slice(chunk);

        let mut acked = false;
        for _ in 0..max_tries {
            if send_tftp_pkt(sys, fd, &dpkt, srv_ip, send_port).is_err() {
                let _ = sys.close_fd(fd);
                return Err(b"sendto failed".to_vec());
            }
            let Ok((rn, _, _)) = sys.net_recvfrom(fd, &mut recv_buf, 0, rexmt_ms) else {
                continue;
            };
            if rn >= 4 {
                let op = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                if op == TFTP_ACK && u16::from_be_bytes([recv_buf[2], recv_buf[3]]) == block {
                    acked = true;
                    break;
                }
                if op == TFTP_ERROR {
                    let _ = sys.close_fd(fd);
                    return Err(b"server returned error".to_vec());
                }
            }
        }
        if !acked {
            let _ = sys.close_fd(fd);
            return Err(b"Transfer timed out.".to_vec());
        }
        offset = end;
        block = block.wrapping_add(1);
        if chunk.len() < 512 {
            break;
        }
    }

    let _ = sys.close_fd(fd);
    if verbose {
        let msg = format!(
            "Sent {total_bytes} bytes from {} to {}\n",
            String::from_utf8_lossy(local),
            String::from_utf8_lossy(remote)
        );
        write_stream(sys, false, msg.as_bytes());
    }
    Ok(total_bytes)
}

fn split_tftp_host_path(spec: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(rest) = spec.strip_prefix(b"[") {
        let end = rest.iter().position(|&b| b == b']')?;
        let after = &rest[end + 1..];
        let path = after.strip_prefix(b":")?;
        return Some((&rest[..end], path));
    }
    let idx = spec.iter().position(|&b| b == b':')?;
    Some((&spec[..idx], &spec[idx + 1..]))
}

fn applet_tftp(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut verbose = opts.iter().any(|(k, _)| matches!(k.as_slice(), b"v" | b"verbose"));
    let mut is_binary = false;
    for (k, v) in opts {
        if matches!(k.as_slice(), b"m" | b"mode") {
            if let Some(val) = v {
                is_binary = val.eq_ignore_ascii_case(b"binary") || val.eq_ignore_ascii_case(b"octet");
            }
        }
    }

    let mut cur_host: Option<Vec<u8>> = pos.first().cloned();
    let mut cur_port: u16 = 69;
    if pos.len() >= 2 {
        let port = &pos[1];
        if let Some(p) = parse_nz_port_u16(port) {
            cur_port = p;
        } else if port.as_slice() == b"tftp" {
            cur_port = 69;
        } else {
            let mut out = Vec::new();
            out.extend_from_slice(port);
            out.extend_from_slice(b": bad port number\n");
            write_stream(sys, false, &out);
        }
    }

    let mut rexmt_sec = 5u64;
    let mut timeout_sec = 25u64;
    let mut trace = false;
    let input = read_stdin_all(sys);
    if input.is_empty() {
        return 0;
    }
    let mut had_err = false;
    let _ = prog;

    for raw_line in input.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let toks = split_ascii_ws(line);
        if toks.is_empty() {
            continue;
        }
        match toks[0] {
            b"quit" | b"q" => break,
            b"?" | b"help" => {
                write_stream(
                    sys,
                    false,
                    b"Commands may be abbreviated.  Commands are:\n\nconnect\t\tconnect to remote tftp\nmode\t\tset file transfer mode\nput\t\tsend file\nget\t\treceive file\nquit\t\texit tftp\nverbose\t\ttoggle verbose mode\ntrace\t\ttoggle packet tracing\nstatus\t\tshow current status\nbinary\t\tset mode to octet\nascii\t\tset mode to netascii\nrexmt\t\tset per-packet retransmission timeout\ntimeout\t\tset total retransmission timeout\n?\t\tprint help information\n",
                );
            }
            b"binary" | b"octet" => is_binary = true,
            b"ascii" | b"netascii" => is_binary = false,
            b"verbose" => verbose = !verbose,
            b"trace" => trace = !trace,
            b"mode" => {
                if toks.len() >= 2 {
                    if toks[1].eq_ignore_ascii_case(b"binary") || toks[1].eq_ignore_ascii_case(b"octet") {
                        is_binary = true;
                    } else if toks[1].eq_ignore_ascii_case(b"ascii")
                        || toks[1].eq_ignore_ascii_case(b"netascii")
                    {
                        is_binary = false;
                    }
                }
            }
            b"connect" => {
                if toks.len() >= 2 {
                    cur_host = Some(toks[1].to_vec());
                    if toks.len() >= 3 {
                        if let Some(p) = parse_nz_port_u16(toks[2]) {
                            cur_port = p;
                        }
                    }
                }
            }
            b"rexmt" => {
                if toks.len() >= 2 {
                    if let Some(n) = parse_pos_u64(toks[1]).filter(|&n| n > 0) {
                        rexmt_sec = n;
                    }
                }
            }
            b"timeout" => {
                if toks.len() >= 2 {
                    if let Some(n) = parse_pos_u64(toks[1]).filter(|&n| n > 0) {
                        timeout_sec = n;
                    }
                }
            }
            b"status" => {
                let msg = format!(
                    "{}\nMode: {}  Verbose: {}  Tracing: {}\nRexmt-interval: {} seconds, Max-timeout: {} seconds\n",
                    if let Some(ref h) = cur_host {
                        format!("Connected to {}.", String::from_utf8_lossy(h))
                    } else {
                        String::from("Not connected.")
                    },
                    if is_binary { "octet" } else { "netascii" },
                    if verbose { "on" } else { "off" },
                    if trace { "on" } else { "off" },
                    rexmt_sec,
                    timeout_sec
                );
                write_stream(sys, false, msg.as_bytes());
            }
            b"get" => {
                if toks.len() < 2 {
                    write_stream(sys, true, b"usage: get host:file [localname]\n");
                    continue;
                }
                let (h, remote, local) = if let Some((hh, rr)) = split_tftp_host_path(toks[1]) {
                    let loc = if toks.len() >= 3 {
                        toks[2]
                    } else {
                        rr.rsplit(|&b| b == b'/').next().unwrap_or(rr)
                    };
                    (hh.to_vec(), rr.to_vec(), loc.to_vec())
                } else {
                    let Some(ref h) = cur_host else {
                        write_stream(sys, true, b"Not connected.\n");
                        had_err = true;
                        continue;
                    };
                    let loc = if toks.len() >= 3 {
                        toks[2]
                    } else {
                        toks[1].rsplit(|&b| b == b'/').next().unwrap_or(toks[1])
                    };
                    (h.clone(), toks[1].to_vec(), loc.to_vec())
                };
                if let Err(e) = tftp_client_get(
                    sys,
                    &h,
                    cur_port,
                    &remote,
                    &local,
                    is_binary,
                    rexmt_sec,
                    timeout_sec,
                    verbose,
                ) {
                    write_stream(sys, true, &e);
                    write_stream(sys, true, b"\n");
                    had_err = true;
                }
            }
            b"put" => {
                if toks.len() < 2 {
                    write_stream(sys, true, b"usage: put localfile [remotefile]\n");
                    continue;
                }
                let local = toks[1];
                let (h, remote) = if toks.len() >= 3 {
                    if let Some((hh, rr)) = split_tftp_host_path(toks[2]) {
                        (hh.to_vec(), rr.to_vec())
                    } else {
                        let Some(ref h) = cur_host else {
                            write_stream(sys, true, b"Not connected.\n");
                            had_err = true;
                            continue;
                        };
                        (h.clone(), toks[2].to_vec())
                    }
                } else {
                    let Some(ref h) = cur_host else {
                        write_stream(sys, true, b"Not connected.\n");
                        had_err = true;
                        continue;
                    };
                    (h.clone(), local.rsplit(|&b| b == b'/').next().unwrap_or(local).to_vec())
                };
                if let Err(e) = tftp_client_put(
                    sys,
                    &h,
                    cur_port,
                    local,
                    &remote,
                    is_binary,
                    rexmt_sec,
                    timeout_sec,
                    verbose,
                ) {
                    write_stream(sys, true, &e);
                    write_stream(sys, true, b"\n");
                    had_err = true;
                }
            }
            _ => {
                write_stream(sys, true, b"?Invalid command\n");
            }
        }
    }
    if had_err { 1 } else { 0 }
}

fn resolve_tftp_confined_path(roots: &[Vec<u8>], req: &[u8]) -> Option<Vec<u8>> {
    if req.is_empty() || req.contains(&0) {
        return None;
    }
    let default_root = roots.first().map(|r| r.as_slice()).unwrap_or(b"/tftpboot");
    if req.starts_with(b"/") {
        let norm = normalize_lexical_path(b"/", req);
        for r in roots {
            let nr = normalize_lexical_path(b"/", r);
            if norm.starts_with(&nr)
                && (norm.len() == nr.len()
                    || nr == b"/"
                    || norm.get(nr.len()) == Some(&b'/'))
            {
                return Some(norm);
            }
        }
        return None;
    }
    // Reject any relative path that tries to escape via '..'
    let mut depth = 0isize;
    for comp in req.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            depth -= 1;
            if depth < 0 {
                return None;
            }
        } else {
            depth += 1;
        }
    }
    let base = normalize_lexical_path(b"/", default_root);
    Some(normalize_lexical_path(&base, req))
}

fn tftpd_open_confined(
    sys: &mut dyn Sys,
    roots: &[Vec<u8>],
    req: &[u8],
    for_write: bool,
    allow_create: bool,
) -> Result<(i32, Vec<u8>), i32> {
    let resolved = resolve_tftp_confined_path(roots, req).ok_or(13)?;
    let chosen_root = if req.starts_with(b"/") {
        roots
            .iter()
            .map(|r| normalize_lexical_path(b"/", r))
            .find(|nr| {
                resolved.starts_with(nr)
                    && (resolved.len() == nr.len()
                        || nr == b"/"
                        || resolved.get(nr.len()) == Some(&b'/'))
            })
            .ok_or(13)?
    } else {
        normalize_lexical_path(
            b"/",
            roots.first().map(|r| r.as_slice()).unwrap_or(b"/tftpboot"),
        )
    };
    let rel = if chosen_root == b"/" {
        resolved.strip_prefix(b"/").unwrap_or(&resolved)
    } else {
        resolved
            .strip_prefix(chosen_root.as_slice())
            .and_then(|s| s.strip_prefix(b"/"))
            .unwrap_or(b"")
    };
    let comps: Vec<&[u8]> = rel
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .collect();
    if comps.is_empty() || comps.contains(&b"..".as_slice()) {
        return Err(13);
    }
    let mut cur_dfd = match sys.open_dir_at(rustbox_sys::AT_FDCWD, &chosen_root, false) {
        Ok(d) => d,
        Err(38) => return Err(38),
        Err(e) => return Err(e),
    };
    for &part in &comps[..comps.len() - 1] {
        match sys.open_dir_at(cur_dfd, part, true) {
            Ok(next) => {
                let _ = sys.close_fd(cur_dfd);
                cur_dfd = next;
            }
            Err(e) => {
                let _ = sys.close_fd(cur_dfd);
                return Err(e);
            }
        }
    }
    let leaf = comps[comps.len() - 1];
    let fd_res = if for_write {
        match sys.fstat_at(cur_dfd, leaf, false) {
            Ok(st) => {
                if (st.mode & 0o170000) != 0o100000 {
                    Err(13)
                } else {
                    sys.open_create_at_nofollow(cur_dfd, leaf, 0o644, true, false)
                }
            }
            Err(2) if allow_create => sys.open_create_at_nofollow(cur_dfd, leaf, 0o644, true, true),
            Err(2) => Err(13),
            Err(e) => Err(e),
        }
    } else {
        match sys.open_at_nofollow(cur_dfd, leaf, false) {
            Ok(fd) => {
                if let Ok(st) = sys.fstat_fd(fd) {
                    if (st.mode & 0o170000) != 0o100000 {
                        let _ = sys.close_fd(fd);
                        Err(13)
                    } else {
                        Ok(fd)
                    }
                } else {
                    Ok(fd)
                }
            }
            Err(e) => Err(e),
        }
    };
    let _ = sys.close_fd(cur_dfd);
    fd_res.map(|fd| (fd, resolved))
}

fn tftpd_handle_request(
    sys: &mut dyn Sys,
    req_pkt: &[u8],
    peer_bytes: &[u8],
    peer_port: u16,
    roots: &[Vec<u8>],
    suppress_enoent: bool,
    allow_create: bool,
) {
    if req_pkt.len() < 4 {
        return;
    }
    let op = u16::from_be_bytes([req_pkt[0], req_pkt[1]]);
    if op != TFTP_RRQ && op != TFTP_WRQ {
        return;
    }
    let rest = &req_pkt[2..];
    let Some(fn_end) = rest.iter().position(|&b| b == 0) else {
        return;
    };
    let filename = &rest[..fn_end];
    let after_fn = &rest[fn_end + 1..];
    let mode_end = after_fn.iter().position(|&b| b == 0).unwrap_or(after_fn.len());
    let mode = &after_fn[..mode_end];
    let is_binary = mode.eq_ignore_ascii_case(b"octet");

    let is_v6 = peer_bytes.len() >= 16;
    let peer_ip = if is_v6 {
        let mut a = [0u8; 16];
        a.copy_from_slice(&peer_bytes[..16]);
        IpAddr::V6(a)
    } else if peer_bytes.len() >= 4 {
        IpAddr::V4([peer_bytes[0], peer_bytes[1], peer_bytes[2], peer_bytes[3]])
    } else {
        IpAddr::V4([127, 0, 0, 1])
    };

    let Ok(tid_fd) = sys.net_socket(if is_v6 { AF_INET6 } else { AF_INET }, SOCK_DGRAM, 0) else {
        return;
    };
    let bound_ok = if is_v6 {
        sys.net_bind_v6(
            tid_fd,
            SockAddrIn6 {
                ip: [0; 16],
                port: 0,
                flowinfo: 0,
                scope_id: 0,
            },
        )
        .is_ok()
    } else {
        sys.net_bind_v4(
            tid_fd,
            SockAddrIn4 {
                ip: [0, 0, 0, 0],
                port: 0,
            },
        )
        .is_ok()
    };
    if !bound_ok {
        let _ = sys.close_fd(tid_fd);
        return;
    }

    let Some(resolved) = resolve_tftp_confined_path(roots, filename) else {
        let err = encode_tftp_err(2, b"Access violation");
        let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
        let _ = sys.close_fd(tid_fd);
        return;
    };

    if op == TFTP_RRQ {
        let raw = match tftpd_open_confined(sys, roots, filename, false, false) {
            Ok((rfd, _)) => {
                let mut out = Vec::new();
                let mut rbuf = [0u8; 4096];
                loop {
                    match sys.read_fd(rfd, &mut rbuf) {
                        Ok(0) => break,
                        Ok(n) => out.extend_from_slice(&rbuf[..n]),
                        Err(4) => continue,
                        Err(_) => {
                            let _ = sys.close_fd(rfd);
                            let err = encode_tftp_err(2, b"Access violation");
                            let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                            let _ = sys.close_fd(tid_fd);
                            return;
                        }
                    }
                }
                let _ = sys.close_fd(rfd);
                out
            }
            Err(38) => match sys.read_file(&resolved) {
                Ok(d) => d,
                Err(_) => {
                    if !suppress_enoent {
                        let err = encode_tftp_err(1, b"File not found");
                        let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                    }
                    let _ = sys.close_fd(tid_fd);
                    return;
                }
            },
            Err(2) => {
                if !suppress_enoent {
                    let err = encode_tftp_err(1, b"File not found");
                    let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                }
                let _ = sys.close_fd(tid_fd);
                return;
            }
            Err(_) => {
                let err = encode_tftp_err(2, b"Access violation");
                let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                let _ = sys.close_fd(tid_fd);
                return;
            }
        };
        let data = if is_binary { raw } else { unix_to_netascii(&raw) };
        let mut off = 0usize;
        let mut block = 1u16;
        let mut rbuf = [0u8; 64];
        loop {
            let end = (off + 512).min(data.len());
            let chunk = &data[off..end];
            let mut pkt = Vec::with_capacity(4 + chunk.len());
            pkt.extend_from_slice(&TFTP_DATA.to_be_bytes());
            pkt.extend_from_slice(&block.to_be_bytes());
            pkt.extend_from_slice(chunk);

            let mut acked = false;
            for _ in 0..5 {
                if send_tftp_pkt(sys, tid_fd, &pkt, peer_ip, peer_port).is_err() {
                    break;
                }
                if let Ok((rn, _, _)) = sys.net_recvfrom(tid_fd, &mut rbuf, 0, 2000) {
                    if rn >= 4
                        && u16::from_be_bytes([rbuf[0], rbuf[1]]) == TFTP_ACK
                        && u16::from_be_bytes([rbuf[2], rbuf[3]]) == block
                    {
                        acked = true;
                        break;
                    }
                }
            }
            if !acked {
                break;
            }
            off = end;
            block = block.wrapping_add(1);
            if chunk.len() < 512 {
                break;
            }
        }
    } else {
        let wfd_opt = match tftpd_open_confined(sys, roots, filename, true, allow_create) {
            Ok((wfd, _)) => Some(wfd),
            Err(38) => {
                if !allow_create && sys.stat(&resolved, false).is_err() {
                    let err = encode_tftp_err(2, b"Access violation");
                    let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                    let _ = sys.close_fd(tid_fd);
                    return;
                }
                None
            }
            Err(_) => {
                let err = encode_tftp_err(2, b"Access violation");
                let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                let _ = sys.close_fd(tid_fd);
                return;
            }
        };
        const MAX_TFTP_FALLBACK_BYTES: usize = 32 * 1024 * 1024;
        let mut ack0 = encode_tftp_ack(0);
        let mut recv_fallback = Vec::new();
        let mut pending_cr = false;
        let mut write_failed = false;
        let mut expected = 1u16;
        let mut rbuf = [0u8; 600];
        let _ = send_tftp_pkt(sys, tid_fd, &ack0, peer_ip, peer_port);
        loop {
            let mut got = false;
            for _ in 0..5 {
                let Ok((rn, from_ip, from_port)) = sys.net_recvfrom(tid_fd, &mut rbuf, 0, 2000) else {
                    let _ = send_tftp_pkt(sys, tid_fd, &ack0, peer_ip, peer_port);
                    continue;
                };
                if from_port != peer_port
                    || parse_ip_literal(&from_ip).is_some_and(|ip| ip != peer_ip)
                {
                    let err = encode_tftp_err(5, b"Unknown transfer ID");
                    if let Some(fip) = parse_ip_literal(&from_ip) {
                        let _ = send_tftp_pkt(sys, tid_fd, &err, fip, from_port);
                    }
                    continue;
                }
                if rn >= 4 && u16::from_be_bytes([rbuf[0], rbuf[1]]) == TFTP_DATA {
                    let blk = u16::from_be_bytes([rbuf[2], rbuf[3]]);
                    if blk == expected {
                        let chunk = &rbuf[4..rn];
                        if let Some(wfd) = wfd_opt {
                            let wr = if is_binary {
                                sys.write_fd(wfd, chunk)
                            } else {
                                let mut out = Vec::with_capacity(chunk.len() + 1);
                                for &b in chunk {
                                    if pending_cr {
                                        if b == b'\n' {
                                            out.push(b'\n');
                                        } else if b == 0 {
                                            out.push(b'\r');
                                        } else {
                                            out.push(b'\r');
                                            if b == b'\r' {
                                                continue;
                                            }
                                            out.push(b);
                                        }
                                        pending_cr = false;
                                    } else if b == b'\r' {
                                        pending_cr = true;
                                    } else {
                                        out.push(b);
                                    }
                                }
                                if out.is_empty() {
                                    Ok(())
                                } else {
                                    sys.write_fd(wfd, &out)
                                }
                            };
                            if wr.is_err() {
                                write_failed = true;
                                let err = encode_tftp_err(3, b"Disk full or allocation exceeded");
                                let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                                break;
                            }
                        } else {
                            if recv_fallback.len().saturating_add(chunk.len()) > MAX_TFTP_FALLBACK_BYTES {
                                write_failed = true;
                                let err = encode_tftp_err(3, b"Disk full or allocation exceeded");
                                let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                                break;
                            }
                            recv_fallback.extend_from_slice(chunk);
                        }
                        ack0 = encode_tftp_ack(blk);
                        let _ = send_tftp_pkt(sys, tid_fd, &ack0, peer_ip, peer_port);
                        expected = expected.wrapping_add(1);
                        got = true;
                        if chunk.len() < 512 {
                            let write_res = if let Some(wfd) = wfd_opt {
                                let wr = if pending_cr && !is_binary {
                                    sys.write_fd(wfd, b"\r")
                                } else {
                                    Ok(())
                                };
                                let cl = sys.close_fd(wfd);
                                wr.and(cl)
                            } else {
                                let final_bytes = if is_binary {
                                    recv_fallback
                                } else {
                                    netascii_to_unix(&recv_fallback)
                                };
                                write_file_all(sys, &resolved, &final_bytes)
                            };
                            if write_res.is_err() {
                                let err = encode_tftp_err(2, b"Access violation");
                                let _ = send_tftp_pkt(sys, tid_fd, &err, peer_ip, peer_port);
                            }
                            let _ = sys.close_fd(tid_fd);
                            return;
                        }
                        break;
                    }
                }
            }
            if !got || write_failed {
                break;
            }
        }
        if let Some(wfd) = wfd_opt {
            let _ = sys.close_fd(wfd);
        }
    }
    let _ = sys.close_fd(tid_fd);
}

fn applet_tftpd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut listen_flag = false;
    let mut port_opt: Option<u16> = None;
    let mut secure_dir: Option<Vec<u8>> = None;
    let mut suppress_enoent = false;
    let mut logging = false;
    let mut allow_create = false;
    let mut run_user: Option<Vec<u8>> = None;
    let mut run_group: Option<Vec<u8>> = None;

    for (k, v) in opts {
        match k.as_slice() {
            b"listen" => listen_flag = true,
            b"l" | b"logging" => logging = true,
            b"n" | b"nonexistent" => suppress_enoent = true,
            b"c" | b"create" => allow_create = true,
            b"u" | b"user" => run_user = v.clone(),
            b"g" | b"group" => run_group = v.clone(),
            b"p" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_port_u16(val) {
                        port_opt = Some(p);
                        listen_flag = true;
                    } else {
                        return simple_err(sys, prog, b"invalid port", 1);
                    }
                }
            }
            b"s" | b"secure-dir" => secure_dir = v.clone(),
            _ => {}
        }
    }

    let mut roots: Vec<Vec<u8>> = Vec::new();
    if let Some(ref sd) = secure_dir {
        if sys.geteuid() == 0 {
            if sys.chroot_dir(sd).is_err() || sys.chdir(b"/").is_err() {
                return simple_err(sys, prog, b"cannot chroot to secure directory", 1);
            }
            roots.push(b"/".to_vec());
        } else {
            roots.push(sd.clone());
        }
    }
    for d in pos {
        roots.push(d.clone());
    }
    if roots.is_empty() {
        roots.push(b"/tftpboot".to_vec());
    }

    if let Some(ref u) = run_user {
        let Some((uname, uid, default_gid)) = inetd_parse_user_group(sys, u) else {
            return simple_err(sys, prog, b"unknown user", 1);
        };
        let gid = if let Some(ref g) = run_group {
            let Some(g_id) = daemon_lookup_group_gid(sys, g) else {
                return simple_err(sys, prog, b"unknown group", 1);
            };
            g_id
        } else {
            default_gid
        };
        if drop_privileges_fail_closed(sys, &uname, uid, gid).is_err() {
            return simple_err(sys, prog, b"failed to drop privileges", 1);
        }
    } else if let Some(ref g) = run_group {
        let Some(gid) = daemon_lookup_group_gid(sys, g) else {
            return simple_err(sys, prog, b"unknown group", 1);
        };
        if sys.setresgid_ids(gid, gid, gid).is_err() && sys.setgid(gid).is_err() {
            return simple_err(sys, prog, b"failed to set group", 1);
        }
    }

    let mut buf = [0u8; 600];
    if !listen_flag {
        match sys.net_recvfrom(0, &mut buf, 0, 5000) {
            Ok((rn, peer_bytes, peer_port)) => {
                tftpd_handle_request(
                    sys,
                    &buf[..rn],
                    &peer_bytes,
                    peer_port,
                    &roots,
                    suppress_enoent,
                    allow_create,
                );
                return 0;
            }
            Err(e) if logging && is_notsock_or_enosys(e) => {
                // -l without -p when fd 0 is not a socket falls back to standalone port 69
            }
            Err(e) if is_timeout_err(e) => return 0,
            Err(_) => return 1,
        }
    }

    let bind_port = port_opt.unwrap_or(69);
    let (sock_fd, _) = match udp_bind_v4(sys, [0, 0, 0, 0], bind_port) {
        Ok(s) => s,
        Err(e) => return simple_err(sys, prog, b"cannot bind UDP port", e.max(1)),
    };

    loop {
        match sys.net_recvfrom(sock_fd, &mut buf, 0, 5000) {
            Ok((rn, peer_bytes, peer_port)) => {
                tftpd_handle_request(
                    sys,
                    &buf[..rn],
                    &peer_bytes,
                    peer_port,
                    &roots,
                    suppress_enoent,
                    allow_create,
                );
            }
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }
    let _ = sys.close_fd(sock_fd);
    0
}

// ============================================================================
// 6. ftp & ftpd (RFC 959)
// ============================================================================

struct NetrcEntry {
    machine: Option<Vec<u8>>,
    login: Option<Vec<u8>>,
    password: Option<Vec<u8>>,
    account: Option<Vec<u8>>,
}

fn parse_netrc(data: &[u8]) -> Vec<NetrcEntry> {
    let mut entries = Vec::new();
    let toks = split_ascii_ws(data);
    let mut i = 0;
    let mut cur: Option<NetrcEntry> = None;
    while i < toks.len() {
        match toks[i] {
            b"machine" => {
                if let Some(e) = cur.take() {
                    entries.push(e);
                }
                i += 1;
                let m = toks.get(i).map(|x| x.to_vec());
                cur = Some(NetrcEntry {
                    machine: m,
                    login: None,
                    password: None,
                    account: None,
                });
            }
            b"default" => {
                if let Some(e) = cur.take() {
                    entries.push(e);
                }
                cur = Some(NetrcEntry {
                    machine: None,
                    login: None,
                    password: None,
                    account: None,
                });
            }
            b"login" => {
                i += 1;
                if let (Some(e), Some(v)) = (cur.as_mut(), toks.get(i)) {
                    e.login = Some(v.to_vec());
                }
            }
            b"password" => {
                i += 1;
                if let (Some(e), Some(v)) = (cur.as_mut(), toks.get(i)) {
                    e.password = Some(v.to_vec());
                }
            }
            b"account" => {
                i += 1;
                if let (Some(e), Some(v)) = (cur.as_mut(), toks.get(i)) {
                    e.account = Some(v.to_vec());
                }
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(e) = cur {
        entries.push(e);
    }
    entries
}

fn ftp_read_reply(
    reader: &mut LineSockReader,
    sys: &mut dyn Sys,
    verbose: bool,
) -> Result<(u16, Vec<u8>), i32> {
    let mut first_code: Option<u16> = None;
    let mut full = Vec::new();
    loop {
        let Some(line) = reader.read_line(sys, 10000)? else {
            return Err(104);
        };
        if verbose {
            write_stream(sys, false, &line);
            write_stream(sys, false, b"\n");
        }
        full.extend_from_slice(&line);
        full.push(b'\n');
        if line.len() >= 3 && line[0..3].iter().all(|b| b.is_ascii_digit()) {
            let code = parse_pos_u64(&line[0..3]).unwrap_or(0) as u16;
            if first_code.is_none() {
                first_code = Some(code);
                if line.len() == 3 || line[3] == b' ' {
                    return Ok((code, full));
                }
            } else if first_code == Some(code) && (line.len() == 3 || line[3] == b' ') {
                return Ok((code, full));
            }
        } else if first_code.is_none() {
            return Ok((0, full));
        }
    }
}

fn ftp_send_cmd(
    ctrl_fd: i32,
    reader: &mut LineSockReader,
    sys: &mut dyn Sys,
    cmd: &[u8],
    verbose: bool,
    debug: bool,
) -> Result<(u16, Vec<u8>), i32> {
    if debug {
        let mut d = b"---> ".to_vec();
        d.extend_from_slice(cmd);
        d.push(b'\n');
        write_stream(sys, false, &d);
    }
    let mut wire = cmd.to_vec();
    wire.extend_from_slice(b"\r\n");
    sock_write_all(sys, ctrl_fd, &wire)?;
    ftp_read_reply(reader, sys, verbose)
}

fn parse_pasv_reply(reply: &[u8]) -> Option<([u8; 4], u16)> {
    let lp = reply.iter().position(|&b| b == b'(')?;
    let rp = reply[lp + 1..].iter().position(|&b| b == b')')? + lp + 1;
    let nums: Vec<u8> = reply[lp + 1..rp]
        .split(|&b| b == b',')
        .filter_map(|t| parse_pos_u64(t.trim_ascii()).map(|n| n as u8))
        .collect();
    if nums.len() != 6 {
        return None;
    }
    let ip = [nums[0], nums[1], nums[2], nums[3]];
    let port = ((nums[4] as u16) << 8) | (nums[5] as u16);
    Some((ip, port))
}

fn parse_epsv_reply(reply: &[u8]) -> Option<u16> {
    let lp = reply.iter().position(|&b| b == b'(')?;
    let rp = reply[lp + 1..].iter().position(|&b| b == b')')? + lp + 1;
    let inner = &reply[lp + 1..rp];
    if inner.len() < 4 {
        return None;
    }
    let delim = inner[0];
    let parts: Vec<&[u8]> = inner.split(|&b| b == delim).collect();
    if parts.len() >= 4 {
        parse_nz_port_u16(parts[3])
    } else {
        None
    }
}

struct FtpClientState {
    ctrl_fd: Option<i32>,
    reader: Option<LineSockReader>,
    peer_ip: Option<IpAddr>,
    host_name: Vec<u8>,
    logged_in: bool,
    passive: bool,
    binary: bool,
    verbose: bool,
    debug: bool,
    globbing: bool,
    prompt: bool,
    bell: bool,
    case_map: bool,
    hash_mode: bool,
    hash_bytes: u64,
    runique: bool,
    sunique: bool,
    epsv4: bool,
    cr_strip: bool,
    sendport: bool,
    trace: bool,
    nmap: Option<(Vec<u8>, Vec<u8>)>,
    ntrans: Option<(Vec<u8>, Vec<u8>)>,
    local_cwd: Vec<u8>,
}

impl FtpClientState {
    fn new(
        passive: bool,
        verbose: bool,
        debug: bool,
        globbing: bool,
        prompt: bool,
        local_cwd: Vec<u8>,
    ) -> Self {
        Self {
            ctrl_fd: None,
            reader: None,
            peer_ip: None,
            host_name: Vec::new(),
            logged_in: false,
            passive,
            binary: false,
            verbose,
            debug,
            globbing,
            prompt,
            bell: false,
            case_map: false,
            hash_mode: false,
            hash_bytes: 1024,
            runique: false,
            sunique: false,
            epsv4: false,
            cr_strip: true,
            sendport: true,
            trace: false,
            nmap: None,
            ntrans: None,
            local_cwd,
        }
    }

    fn disconnect(&mut self, sys: &mut dyn Sys) {
        if let Some(fd) = self.ctrl_fd.take() {
            let _ = sys.close_fd(fd);
        }
        self.reader = None;
        self.peer_ip = None;
        self.logged_in = false;
    }

    fn connect_and_login(
        &mut self,
        sys: &mut dyn Sys,
        host: &[u8],
        port: u16,
        family_pref: u8,
        auto_login: bool,
        netrc_path: Option<&[u8]>,
    ) -> bool {
        self.disconnect(sys);
        let Ok((fd, ip)) = tcp_connect_host(sys, host, port, family_pref, 5000) else {
            write_stream(sys, true, b"ftp: connect failed\n");
            return false;
        };
        let mut reader = LineSockReader::new(fd);
        let Ok((code, _)) = ftp_read_reply(&mut reader, sys, self.verbose) else {
            let _ = sys.close_fd(fd);
            return false;
        };
        if code >= 400 {
            let _ = sys.close_fd(fd);
            return false;
        }
        self.ctrl_fd = Some(fd);
        self.reader = Some(reader);
        self.peer_ip = Some(ip);
        self.host_name = host.to_vec();

        if auto_login {
            let npath = if let Some(p) = netrc_path {
                p.to_vec()
            } else if let Some(home) = sys.env_var(b"HOME") {
                path_join(&home, b".netrc")
            } else {
                b"/.netrc".to_vec()
            };
            if let Ok(data) = sys.read_file(&npath) {
                let entries = parse_netrc(&data);
                let matched = entries
                    .iter()
                    .find(|e| e.machine.as_deref() == Some(host))
                    .or_else(|| entries.iter().find(|e| e.machine.is_none()));
                if let Some(ent) = matched {
                    if let Some(ref u) = ent.login {
                        let _ = self.do_login(
                            sys,
                            u,
                            ent.password.as_deref(),
                            ent.account.as_deref(),
                        );
                    }
                }
            }
        }
        true
    }

    fn cmd(&mut self, sys: &mut dyn Sys, command: &[u8]) -> Option<(u16, Vec<u8>)> {
        let fd = self.ctrl_fd?;
        let reader = self.reader.as_mut()?;
        match ftp_send_cmd(fd, reader, sys, command, self.verbose, self.debug) {
            Ok(r) => Some(r),
            Err(_) => {
                self.disconnect(sys);
                None
            }
        }
    }

    fn do_login(
        &mut self,
        sys: &mut dyn Sys,
        user: &[u8],
        pass: Option<&[u8]>,
        acct: Option<&[u8]>,
    ) -> bool {
        let mut ucmd = b"USER ".to_vec();
        ucmd.extend_from_slice(user);
        let Some((code, _)) = self.cmd(sys, &ucmd) else {
            return false;
        };
        if code == 230 {
            self.logged_in = true;
            return true;
        }
        if code == 331 {
            let pw = pass.unwrap_or(b"anonymous@");
            let mut pcmd = b"PASS ".to_vec();
            pcmd.extend_from_slice(pw);
            let Some((pcode, _)) = self.cmd(sys, &pcmd) else {
                return false;
            };
            if pcode == 332 {
                let mut acmd = b"ACCT ".to_vec();
                acmd.extend_from_slice(acct.unwrap_or(b""));
                if let Some((acode, _)) = self.cmd(sys, &acmd) {
                    self.logged_in = acode == 230 || acode == 202;
                    return self.logged_in;
                }
                return false;
            }
            self.logged_in = pcode == 230;
            return self.logged_in;
        }
        false
    }

    fn open_data_and_run(&mut self, sys: &mut dyn Sys, ftp_cmd: &[u8]) -> Option<(i32, Option<i32>)> {
        let peer_ip = self.peer_ip?;
        if self.passive {
            if matches!(peer_ip, IpAddr::V6(_)) {
                let (code, rep) = self.cmd(sys, b"EPSV")?;
                if code != 229 {
                    return None;
                }
                let dport = parse_epsv_reply(&rep)?;
                let IpAddr::V6(v6) = peer_ip else { return None };
                let dfd = sys.net_socket(AF_INET6, SOCK_STREAM, 0).ok()?;
                if sys
                    .net_connect_v6(
                        dfd,
                        SockAddrIn6 {
                            ip: v6,
                            port: dport,
                            flowinfo: 0,
                            scope_id: 0,
                        },
                        5000,
                    )
                    .is_err()
                {
                    let _ = sys.close_fd(dfd);
                    return None;
                }
                let (c2, _) = self.cmd(sys, ftp_cmd)?;
                if c2 >= 400 {
                    let _ = sys.close_fd(dfd);
                    return None;
                }
                return Some((dfd, None));
            }
            let (code, rep) = self.cmd(sys, b"PASV")?;
            if code != 227 {
                return None;
            }
            let (dip, dport) = parse_pasv_reply(&rep)?;
            // Reject third-party PASV IPv4 addresses (anti-bounce / SSRF protection
            // matching GNU inetutils ftp/ftp.c:1418-1438).
            match peer_ip {
                IpAddr::V4(ctrl_ip) if dip == ctrl_ip => {}
                _ => return None,
            }
            let dfd = sys.net_socket(AF_INET, SOCK_STREAM, 0).ok()?;
            if sys
                .net_connect_v4(dfd, SockAddrIn4 { ip: dip, port: dport }, 5000)
                .is_err()
            {
                let _ = sys.close_fd(dfd);
                return None;
            }
            let (c2, _) = self.cmd(sys, ftp_cmd)?;
            if c2 >= 400 {
                let _ = sys.close_fd(dfd);
                return None;
            }
            Some((dfd, None))
        } else {
            let bind_ip = match peer_ip {
                IpAddr::V4(ip) if ip == [127, 0, 0, 1] => [127, 0, 0, 1],
                _ => [127, 0, 0, 1],
            };
            let (lfd, lport) = tcp_listen_v4(sys, bind_ip, 0, 1).ok()?;
            let port_cmd = format!(
                "PORT {},{},{},{},{},{}",
                bind_ip[0],
                bind_ip[1],
                bind_ip[2],
                bind_ip[3],
                lport >> 8,
                lport & 0xff
            );
            let Some((pcode, _)) = self.cmd(sys, port_cmd.as_bytes()) else {
                let _ = sys.close_fd(lfd);
                return None;
            };
            if pcode >= 400 {
                let _ = sys.close_fd(lfd);
                return None;
            }
            let Some((c2, _)) = self.cmd(sys, ftp_cmd) else {
                let _ = sys.close_fd(lfd);
                return None;
            };
            if c2 >= 400 {
                let _ = sys.close_fd(lfd);
                return None;
            }
            let Ok((dfd, _, _)) = sys.net_accept(lfd, 5000) else {
                let _ = sys.close_fd(lfd);
                return None;
            };
            let _ = sys.close_fd(lfd);
            Some((dfd, None))
        }
    }

    fn finish_data(&mut self, sys: &mut dyn Sys, dfd: i32) {
        let _ = sys.close_fd(dfd);
        if let (Some(_), Some(reader)) = (self.ctrl_fd, self.reader.as_mut()) {
            let _ = ftp_read_reply(reader, sys, self.verbose);
        }
    }

    fn read_data_all(&mut self, sys: &mut dyn Sys, dfd: i32) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match sock_read_with_timeout(sys, dfd, &mut buf, 5000) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        self.finish_data(sys, dfd);
        out
    }

    fn local_path(&self, p: &[u8]) -> Vec<u8> {
        if p.starts_with(b"/") {
            p.to_vec()
        } else {
            path_join(&self.local_cwd, p)
        }
    }
}

fn ftp_parse_hash_size(tok: &[u8]) -> Option<u64> {
    let mut num_end = 0usize;
    while num_end < tok.len() && tok[num_end].is_ascii_digit() {
        num_end += 1;
    }
    if num_end == 0 {
        return None;
    }
    let mut val = parse_pos_u64(&tok[..num_end])?;
    if num_end < tok.len() {
        match tok[num_end] {
            b'g' | b'G' => val = val.saturating_mul(1024 * 1024 * 1024),
            b'm' | b'M' => val = val.saturating_mul(1024 * 1024),
            b'k' | b'K' => val = val.saturating_mul(1024),
            _ => {}
        }
    }
    if val == 0 {
        val = 1024;
    }
    Some(val)
}

fn ftp_onoff(v: bool) -> &'static str {
    if v { "on" } else { "off" }
}

fn ftp_format_status(
    st: &FtpClientState,
    proxy_st: &FtpClientState,
    is_proxy: bool,
    family_pref: u8,
    macros: &[(Vec<u8>, Vec<Vec<u8>>)],
) -> Vec<u8> {
    let mut out = String::new();
    if st.ctrl_fd.is_some() {
        let _ = writeln!(out, "Connected to {}.", String::from_utf8_lossy(&st.host_name));
    } else {
        out.push_str("Not connected.\n");
    }
    let fam_s = match family_pref {
        4 => "IPv4",
        6 => "IPv6",
        _ => "any",
    };
    let _ = writeln!(out, "Connection addressing: {fam_s}");
    if !is_proxy {
        if proxy_st.ctrl_fd.is_some() {
            let _ = writeln!(
                out,
                "Connected for proxy commands to {}.",
                String::from_utf8_lossy(&proxy_st.host_name)
            );
        } else {
            out.push_str("No proxy connection.\n");
        }
    }
    let typ = if st.ctrl_fd.is_some() {
        if st.binary { "binary" } else { "ascii" }
    } else {
        ""
    };
    let (mode_s, form_s, struct_s) = if st.ctrl_fd.is_some() {
        ("stream", "non-print", "file")
    } else {
        ("", "", "")
    };
    let _ = writeln!(
        out,
        "Mode: {mode_s}; Type: {typ}; Form: {form_s}; Structure: {struct_s}"
    );
    let _ = writeln!(
        out,
        "Verbose: {}; Bell: {}; Prompting: {}; Globbing: {}",
        ftp_onoff(st.verbose),
        ftp_onoff(st.bell),
        ftp_onoff(st.prompt),
        ftp_onoff(st.globbing),
    );
    let _ = writeln!(
        out,
        "Store unique: {}; Receive unique: {}",
        ftp_onoff(st.sunique),
        ftp_onoff(st.runique),
    );
    let _ = writeln!(
        out,
        "Case: {}; CR stripping: {}",
        ftp_onoff(st.case_map),
        ftp_onoff(st.cr_strip),
    );
    if let Some((ref tin, ref tout)) = st.ntrans {
        let _ = writeln!(
            out,
            "Ntrans: (in) {} (out) {}",
            String::from_utf8_lossy(tin),
            String::from_utf8_lossy(tout)
        );
    } else {
        out.push_str("Ntrans: off\n");
    }
    if let Some((ref min, ref mout)) = st.nmap {
        let _ = writeln!(
            out,
            "Nmap: (in) {} (out) {}",
            String::from_utf8_lossy(min),
            String::from_utf8_lossy(mout)
        );
    } else {
        out.push_str("Nmap: off\n");
    }
    let _ = writeln!(
        out,
        "Hash mark printing: {}; Use of PORT cmds: {}",
        ftp_onoff(st.hash_mode),
        ftp_onoff(st.sendport),
    );
    let _ = writeln!(
        out,
        "Use of EPRT/EPSV for IPv4: {}",
        ftp_onoff(st.epsv4),
    );
    if !macros.is_empty() {
        out.push_str("Macros:\n");
        for (name, _) in macros {
            let _ = writeln!(out, "\t{}", String::from_utf8_lossy(name));
        }
    }
    out.into_bytes()
}

fn ftp_help_listing() -> &'static [u8] {
    b"Commands may be abbreviated.  Commands are:\n\n\
!\t\tdir\t\tmacdef\t\tproxy\t\tsize\n\
$\t\tdisconnect\tmdelete\t\tsendport\tstatus\n\
account\t\tepsv4\t\tmdir\t\tput\t\tstruct\n\
append\t\tform\t\tmget\t\tpwd\t\tsystem\n\
ascii\t\tget\t\tmkdir\t\tquit\t\tsunique\n\
bell\t\tglob\t\tmls\t\tquote\t\ttenex\n\
binary\t\thash\t\tmode\t\trecv\t\ttrace\n\
bye\t\thelp\t\tmodtime\t\treget\t\ttype\n\
case\t\tidle\t\tmput\t\trstatus\t\tuser\n\
cd\t\timage\t\tnewer\t\trhelp\t\tumask\n\
cdup\t\tipany\t\tnmap\t\trename\t\tverbose\n\
chmod\t\tipv4\t\tnlist\t\treset\t\t?\n\
close\t\tipv6\t\tntrans\t\trestart\n\
cr\t\tlcd\t\topen\t\trmdir\n\
delete\t\tlpwd\t\tpassive\t\trunique\n\
debug\t\tls\t\tprompt\t\tsend\n"
}

fn ftp_expand_macro_line(raw: &[u8], args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'$' && i + 1 < raw.len() {
            let nx = raw[i + 1];
            if nx.is_ascii_digit() && nx != b'0' {
                let aidx = (nx - b'1') as usize;
                if let Some(val) = args.get(aidx) {
                    out.extend_from_slice(val);
                }
                i += 2;
                continue;
            }
            if nx == b'*' {
                for (k, a) in args.iter().enumerate() {
                    if k > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(a);
                }
                i += 2;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn ftp_exec_toks(
    toks: &[&[u8]],
    lines: &[&[u8]],
    line_idx: &mut usize,
    st: &mut FtpClientState,
    proxy_st: &mut FtpClientState,
    is_proxy: bool,
    family_pref: &mut u8,
    auto_login: bool,
    netrc_path: Option<&[u8]>,
    macros: &mut Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    sys: &mut dyn Sys,
    depth: usize,
) -> bool {
    if toks.is_empty() {
        return false;
    }
    let cmd = toks[0];
    if cmd == b"quit" || cmd == b"bye" {
        if st.ctrl_fd.is_some() {
            let _ = st.cmd(sys, b"QUIT");
            st.disconnect(sys);
        }
        return true;
    }
    if cmd == b"help" || cmd == b"?" {
        let _ = FTP_HELP_STATUS_LEN;
        let _ = FTP_HELP_STATUS_ZLIB;
        write_stream(sys, false, ftp_help_listing());
        return false;
    }
    if cmd == b"status" {
        let msg = ftp_format_status(st, proxy_st, is_proxy, *family_pref, macros);
        write_stream(sys, false, &msg);
        return false;
    }
    if cmd == b"proxy" && !is_proxy {
        if toks.len() > 1 {
            return ftp_exec_toks(
                &toks[1..],
                lines,
                line_idx,
                proxy_st,
                st,
                true,
                family_pref,
                auto_login,
                netrc_path,
                macros,
                sys,
                depth,
            );
        } else if *line_idx < lines.len() {
            let next_line = lines[*line_idx];
            *line_idx += 1;
            let next_toks = split_ascii_ws(next_line);
            return ftp_exec_toks(
                &next_toks,
                lines,
                line_idx,
                proxy_st,
                st,
                true,
                family_pref,
                auto_login,
                netrc_path,
                macros,
                sys,
                depth,
            );
        }
        return false;
    }
    if cmd == b"macdef" {
        if let Some(&name) = toks.get(1) {
            let mut body = Vec::new();
            while *line_idx < lines.len() {
                let l = lines[*line_idx];
                *line_idx += 1;
                if l.is_empty() {
                    break;
                }
                body.push(l.to_vec());
            }
            if let Some(entry) = macros.iter_mut().find(|(n, _)| n.as_slice() == name) {
                entry.1 = body;
            } else {
                macros.push((name.to_vec(), body));
            }
        }
        return false;
    }
    if cmd == b"$" || cmd.starts_with(b"$") {
        if depth >= 64 {
            return false;
        }
        let (mname, margs): (&[u8], &[&[u8]]) = if cmd == b"$" {
            if let Some(&n) = toks.get(1) {
                (n, &toks[2..])
            } else {
                return false;
            }
        } else {
            (&cmd[1..], &toks[1..])
        };
        if let Some((_, body)) = macros.iter().find(|(n, _)| n.as_slice() == mname).cloned() {
            let expanded: Vec<Vec<u8>> = body
                .iter()
                .map(|l| ftp_expand_macro_line(l, margs))
                .collect();
            let refs: Vec<&[u8]> = expanded.iter().map(|v| v.as_slice()).collect();
            let mut sub_idx = 0usize;
            while sub_idx < refs.len() {
                let l = refs[sub_idx];
                sub_idx += 1;
                let sub_toks = split_ascii_ws(l);
                if ftp_exec_toks(
                    &sub_toks,
                    &refs,
                    &mut sub_idx,
                    st,
                    proxy_st,
                    is_proxy,
                    family_pref,
                    auto_login,
                    netrc_path,
                    macros,
                    sys,
                    depth + 1,
                ) {
                    return true;
                }
            }
        } else {
            let mut msg = b"'".to_vec();
            msg.extend_from_slice(mname);
            msg.extend_from_slice(b"' macro not found.\n");
            write_stream(sys, false, &msg);
        }
        return false;
    }

    match cmd {
        b"open" => {
            if toks.len() >= 2 {
                let port = toks.get(2).and_then(|p| parse_nz_port_u16(p)).unwrap_or(21);
                let _ = st.connect_and_login(
                    sys,
                    toks[1],
                    port,
                    *family_pref,
                    auto_login,
                    netrc_path,
                );
            }
        }
        b"close" | b"disconnect" => {
            if st.ctrl_fd.is_some() {
                let _ = st.cmd(sys, b"QUIT");
                st.disconnect(sys);
            } else {
                write_stream(sys, false, b"Not connected.\n");
            }
        }
        b"user" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if toks.len() >= 2 {
                let _ = st.do_login(sys, toks[1], toks.get(2).copied(), toks.get(3).copied());
            }
        }
        b"passive" => {
            st.passive = !st.passive;
            let msg = format!("Passive mode {}.\n", ftp_onoff(st.passive));
            write_stream(sys, false, msg.as_bytes());
        }
        b"verbose" => {
            st.verbose = !st.verbose;
            let msg = format!("Verbose mode {}.\n", ftp_onoff(st.verbose));
            write_stream(sys, false, msg.as_bytes());
        }
        b"debug" => {
            st.debug = !st.debug;
            let msg = format!(
                "Debugging {} (debug={}).\n",
                ftp_onoff(st.debug),
                u8::from(st.debug)
            );
            write_stream(sys, false, msg.as_bytes());
        }
        b"glob" => {
            st.globbing = !st.globbing;
            let msg = format!("Globbing {}.\n", ftp_onoff(st.globbing));
            write_stream(sys, false, msg.as_bytes());
        }
        b"prompt" => {
            st.prompt = !st.prompt;
            let msg = format!("Interactive mode {}.\n", ftp_onoff(st.prompt));
            write_stream(sys, false, msg.as_bytes());
        }
        b"bell" => {
            st.bell = !st.bell;
            let msg = format!("Bell mode {}.\n", ftp_onoff(st.bell));
            write_stream(sys, false, msg.as_bytes());
        }
        b"case" => {
            st.case_map = !st.case_map;
            let msg = format!("Case mapping {}.\n", ftp_onoff(st.case_map));
            write_stream(sys, false, msg.as_bytes());
        }
        b"runique" => {
            st.runique = !st.runique;
            let msg = format!("Receive unique {}.\n", ftp_onoff(st.runique));
            write_stream(sys, false, msg.as_bytes());
        }
        b"sunique" => {
            st.sunique = !st.sunique;
            let msg = format!("Store unique {}.\n", ftp_onoff(st.sunique));
            write_stream(sys, false, msg.as_bytes());
        }
        b"epsv4" => {
            st.epsv4 = !st.epsv4;
            let msg = format!("Use of EPRT/EPSV for IPv4: {}.\n", ftp_onoff(st.epsv4));
            write_stream(sys, false, msg.as_bytes());
        }
        b"cr" => {
            st.cr_strip = !st.cr_strip;
            let msg = format!(
                "Carriage return stripping {}.\n",
                ftp_onoff(st.cr_strip)
            );
            write_stream(sys, false, msg.as_bytes());
        }
        b"sendport" => {
            st.sendport = !st.sendport;
            let msg = format!("Use of PORT cmds {}.\n", ftp_onoff(st.sendport));
            write_stream(sys, false, msg.as_bytes());
        }
        b"trace" => {
            st.trace = !st.trace;
            let msg = format!("Packet tracing {}.\n", ftp_onoff(st.trace));
            write_stream(sys, false, msg.as_bytes());
        }
        b"hash" => {
            if let Some(&arg) = toks.get(1) {
                if let Some(sz) = ftp_parse_hash_size(arg) {
                    st.hash_bytes = sz;
                    st.hash_mode = true;
                } else {
                    st.hash_mode = !st.hash_mode;
                }
            } else {
                st.hash_mode = !st.hash_mode;
            }
            if st.hash_mode {
                let msg = format!("Hash mark printing on ({} bytes/hash mark).\n", st.hash_bytes);
                write_stream(sys, false, msg.as_bytes());
            } else {
                write_stream(sys, false, b"Hash mark printing off.\n");
            }
        }
        b"ipv4" => {
            *family_pref = 4;
            write_stream(sys, false, b"Selecting addresses: IPv4.\n");
        }
        b"ipv6" => {
            *family_pref = 6;
            write_stream(sys, false, b"Selecting addresses: IPv6.\n");
        }
        b"ipany" => {
            *family_pref = 0;
            write_stream(sys, false, b"Selecting addresses: any.\n");
        }
        b"nmap" => {
            if toks.len() == 1 {
                st.nmap = None;
                write_stream(sys, false, b"Nmap off.\n");
            } else if toks.len() == 2 {
                if *line_idx < lines.len() {
                    let l2 = lines[*line_idx];
                    *line_idx += 1;
                    let t2 = split_ascii_ws(l2);
                    let out_pat = t2.first().copied().unwrap_or(l2.trim_ascii());
                    st.nmap = Some((toks[1].to_vec(), out_pat.to_vec()));
                } else {
                    st.nmap = None;
                    write_stream(sys, false, b"Usage: nmap [mapin mapout]\n");
                }
            } else {
                st.nmap = Some((toks[1].to_vec(), toks[2].to_vec()));
            }
        }
        b"ntrans" => {
            if toks.len() == 1 {
                st.ntrans = None;
                write_stream(sys, false, b"Ntrans off.\n");
            } else {
                let out_chars = toks.get(2).copied().unwrap_or(b"");
                st.ntrans = Some((toks[1].to_vec(), out_chars.to_vec()));
            }
        }
        b"lpwd" => {
            let mut msg = b"Local directory is ".to_vec();
            msg.extend_from_slice(&st.local_cwd);
            msg.push(b'\n');
            write_stream(sys, false, &msg);
        }
        b"lcd" => {
            let target = toks.get(1).copied().unwrap_or(b"/");
            let new_dir = match sys.chdir(target) {
                Ok(()) => sys
                    .getcwd()
                    .unwrap_or_else(|_| normalize_lexical_path(&st.local_cwd, target)),
                Err(38) => normalize_lexical_path(&st.local_cwd, target),
                Err(_) => normalize_lexical_path(&st.local_cwd, target),
            };
            st.local_cwd = new_dir;
            let mut msg = b"Local directory now ".to_vec();
            msg.extend_from_slice(&st.local_cwd);
            msg.push(b'\n');
            write_stream(sys, false, &msg);
        }
        b"binary" | b"image" => {
            st.binary = true;
            if st.ctrl_fd.is_some() {
                let _ = st.cmd(sys, b"TYPE I");
            }
        }
        b"ascii" => {
            st.binary = false;
            if st.ctrl_fd.is_some() {
                let _ = st.cmd(sys, b"TYPE A");
            }
        }
        b"type" => {
            if let Some(t) = toks.get(1) {
                if t.eq_ignore_ascii_case(b"binary") || t.eq_ignore_ascii_case(b"image") {
                    st.binary = true;
                    if st.ctrl_fd.is_some() {
                        let _ = st.cmd(sys, b"TYPE I");
                    }
                } else if t.eq_ignore_ascii_case(b"ascii") {
                    st.binary = false;
                    if st.ctrl_fd.is_some() {
                        let _ = st.cmd(sys, b"TYPE A");
                    }
                }
            } else {
                let msg = if st.binary {
                    b"Using binary mode to transfer files.\n".as_slice()
                } else {
                    b"Using ascii mode to transfer files.\n".as_slice()
                };
                write_stream(sys, false, msg);
            }
        }
        b"pwd" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some((_, rep)) = st.cmd(sys, b"PWD") {
                if !st.verbose {
                    write_stream(sys, false, &rep);
                }
            }
        }
        b"cd" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some(dir) = toks.get(1) {
                let mut c = b"CWD ".to_vec();
                c.extend_from_slice(dir);
                let _ = st.cmd(sys, &c);
            }
        }
        b"cdup" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else {
                let _ = st.cmd(sys, b"CDUP");
            }
        }
        b"mkdir" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some(dir) = toks.get(1) {
                let mut c = b"MKD ".to_vec();
                c.extend_from_slice(dir);
                let _ = st.cmd(sys, &c);
            }
        }
        b"rmdir" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some(dir) = toks.get(1) {
                let mut c = b"RMD ".to_vec();
                c.extend_from_slice(dir);
                let _ = st.cmd(sys, &c);
            }
        }
        b"delete" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some(f) = toks.get(1) {
                let mut c = b"DELE ".to_vec();
                c.extend_from_slice(f);
                let _ = st.cmd(sys, &c);
            }
        }
        b"rename" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if toks.len() >= 3 {
                let mut c1 = b"RNFR ".to_vec();
                c1.extend_from_slice(toks[1]);
                if let Some((code, _)) = st.cmd(sys, &c1) {
                    if code == 350 {
                        let mut c2 = b"RNTO ".to_vec();
                        c2.extend_from_slice(toks[2]);
                        let _ = st.cmd(sys, &c2);
                    }
                }
            }
        }
        b"size" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some(f) = toks.get(1) {
                let mut c = b"SIZE ".to_vec();
                c.extend_from_slice(f);
                if let Some((_, rep)) = st.cmd(sys, &c) {
                    if !st.verbose {
                        write_stream(sys, false, &rep);
                    }
                }
            }
        }
        b"system" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some((_, rep)) = st.cmd(sys, b"SYST") {
                if !st.verbose {
                    write_stream(sys, false, &rep);
                }
            }
        }
        b"quote" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if toks.len() >= 2 {
                let mut c = Vec::new();
                for (idx, t) in toks[1..].iter().enumerate() {
                    if idx > 0 {
                        c.push(b' ');
                    }
                    c.extend_from_slice(t);
                }
                let _ = st.cmd(sys, &c);
            }
        }
        b"ls" | b"dir" | b"nlist" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else {
                let is_long = cmd == b"dir";
                let mut fcmd = if is_long {
                    b"LIST".to_vec()
                } else {
                    b"NLST".to_vec()
                };
                if let Some(dir) = toks.get(1) {
                    fcmd.push(b' ');
                    fcmd.extend_from_slice(dir);
                }
                if let Some((dfd, _)) = st.open_data_and_run(sys, &fcmd) {
                    let listing = st.read_data_all(sys, dfd);
                    if let Some(loc) = toks.get(2) {
                        let lp = st.local_path(loc);
                        let _ = write_file_all(sys, &lp, &listing);
                    } else {
                        write_stream(sys, false, &listing);
                    }
                }
            }
        }
        b"get" | b"recv" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some(remote) = toks.get(1) {
                let loc_name = toks
                    .get(2)
                    .copied()
                    .unwrap_or_else(|| remote.rsplit(|&b| b == b'/').next().unwrap_or(remote));
                let lp = st.local_path(loc_name);
                let mut fcmd = b"RETR ".to_vec();
                fcmd.extend_from_slice(remote);
                if let Some((dfd, _)) = st.open_data_and_run(sys, &fcmd) {
                    let data = st.read_data_all(sys, dfd);
                    let out_data = if st.binary { data } else { netascii_to_unix(&data) };
                    let _ = write_file_all(sys, &lp, &out_data);
                }
            }
        }
        b"mget" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else {
                for &pat in &toks[1..] {
                    let mut names = Vec::new();
                    if st.globbing && (pat.contains(&b'*') || pat.contains(&b'?')) {
                        if let Some((dfd, _)) = st.open_data_and_run(sys, b"NLST") {
                            let listing = st.read_data_all(sys, dfd);
                            for l in listing.split(|&b| b == b'\n') {
                                let name = l.strip_suffix(b"\r").unwrap_or(l).trim_ascii();
                                if !name.is_empty() && fnmatch_noflags(pat, name) {
                                    names.push(name.to_vec());
                                }
                            }
                        }
                    } else {
                        names.push(pat.to_vec());
                    }
                    for rname in names {
                        let loc_name = rname.rsplit(|&b| b == b'/').next().unwrap_or(&rname);
                        let lp = st.local_path(loc_name);
                        let mut fcmd = b"RETR ".to_vec();
                        fcmd.extend_from_slice(&rname);
                        if let Some((dfd, _)) = st.open_data_and_run(sys, &fcmd) {
                            let data = st.read_data_all(sys, dfd);
                            let out_data = if st.binary { data } else { netascii_to_unix(&data) };
                            let _ = write_file_all(sys, &lp, &out_data);
                        }
                    }
                }
            }
        }
        b"put" | b"send" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else if let Some(loc_arg) = toks.get(1) {
                let lp = st.local_path(loc_arg);
                let remote = toks
                    .get(2)
                    .copied()
                    .unwrap_or_else(|| loc_arg.rsplit(|&b| b == b'/').next().unwrap_or(loc_arg));
                if let Ok(raw) = sys.read_file(&lp) {
                    let wire_data = if st.binary { raw } else { unix_to_netascii(&raw) };
                    let mut fcmd = b"STOR ".to_vec();
                    fcmd.extend_from_slice(remote);
                    if let Some((dfd, _)) = st.open_data_and_run(sys, &fcmd) {
                        let _ = sock_write_all(sys, dfd, &wire_data);
                        st.finish_data(sys, dfd);
                    }
                }
            }
        }
        b"mput" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            } else {
                for &pat in &toks[1..] {
                    let mut files = Vec::new();
                    if st.globbing && (pat.contains(&b'*') || pat.contains(&b'?')) {
                        if let Ok(entries) = sys.read_dir(&st.local_cwd) {
                            for (name, _) in entries {
                                if fnmatch_noflags(pat, &name) {
                                    files.push(name);
                                }
                            }
                        }
                    } else {
                        files.push(pat.to_vec());
                    }
                    for fname in files {
                        let lp = st.local_path(&fname);
                        if let Ok(raw) = sys.read_file(&lp) {
                            let wire_data = if st.binary { raw } else { unix_to_netascii(&raw) };
                            let mut fcmd = b"STOR ".to_vec();
                            fcmd.extend_from_slice(&fname);
                            if let Some((dfd, _)) = st.open_data_and_run(sys, &fcmd) {
                                let _ = sock_write_all(sys, dfd, &wire_data);
                                st.finish_data(sys, dfd);
                            }
                        }
                    }
                }
            }
        }
        b"chmod" | b"idle" | b"modtime" | b"newer" | b"reget" | b"restart" | b"rhelp"
        | b"rstatus" | b"site" | b"umask" | b"append" | b"mdelete" | b"mdir" | b"mls"
        | b"account" | b"form" | b"mode" | b"struct" | b"reset" | b"tenex" => {
            if st.ctrl_fd.is_none() {
                write_stream(sys, false, b"Not connected.\n");
            }
        }
        _ => {
            write_stream(sys, false, b"?Invalid command\n");
        }
    }
    false
}

fn applet_ftp(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let input = read_stdin_all(sys);
    if input.is_empty() && pos.is_empty() {
        return 0;
    }

    let mut auto_login = true;
    let mut verbose = false;
    let mut passive = false;
    let mut debug = false;
    let mut globbing = true;
    let mut prompt = true;
    let mut family_pref: u8 = 0;
    let mut netrc_path: Option<Vec<u8>> = None;

    for (k, v) in opts {
        match k.as_slice() {
            b"n" | b"no-login" => auto_login = false,
            b"v" | b"verbose" => verbose = true,
            b"p" | b"passive" => passive = true,
            b"A" | b"active" => passive = false,
            b"d" | b"debug" => debug = true,
            b"g" | b"no-glob" => globbing = false,
            b"i" | b"no-prompt" => prompt = false,
            b"N" | b"netrc" => netrc_path = v.clone(),
            b"4" | b"ipv4" => family_pref = 4,
            b"6" | b"ipv6" => family_pref = 6,
            _ => {}
        }
    }

    let local_cwd = sys.getcwd().unwrap_or_else(|_| b"/".to_vec());
    let mut st = FtpClientState::new(passive, verbose, debug, globbing, prompt, local_cwd.clone());
    let mut proxy_st = FtpClientState::new(passive, verbose, debug, globbing, prompt, local_cwd);

    if let Some(host_arg) = pos.first() {
        let port = pos
            .get(1)
            .and_then(|p| parse_nz_port_u16(p))
            .unwrap_or(21);
        let (user_opt, host) = match host_arg.iter().position(|&b| b == b'@') {
            Some(idx) => (Some(&host_arg[..idx]), &host_arg[idx + 1..]),
            None => (None, host_arg.as_slice()),
        };
        if st.connect_and_login(
            sys,
            host,
            port,
            family_pref,
            auto_login && user_opt.is_none(),
            netrc_path.as_deref(),
        ) {
            if let Some(u) = user_opt {
                let _ = st.do_login(sys, u, None, None);
            }
        }
    }

    let _ = prog;
    let lines: Vec<&[u8]> = input
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect();
    let mut macros: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
    let mut line_idx = 0usize;
    while line_idx < lines.len() {
        let line = lines[line_idx];
        line_idx += 1;
        let toks = split_ascii_ws(line);
        if toks.is_empty() {
            continue;
        }
        if ftp_exec_toks(
            &toks,
            &lines,
            &mut line_idx,
            &mut st,
            &mut proxy_st,
            false,
            &mut family_pref,
            auto_login,
            netrc_path.as_deref(),
            &mut macros,
            sys,
            0,
        ) {
            break;
        }
    }
    proxy_st.disconnect(sys);
    st.disconnect(sys);
    0
}

fn daemon_lookup_passwd_user(sys: &dyn Sys, username: &[u8]) -> Option<(u32, u32, Vec<u8>, Vec<u8>)> {
    if username.is_empty() || username.contains(&b':') || username.contains(&b'\n') || username.contains(&0) {
        return None;
    }
    let raw = sys.read_file(b"/etc/passwd").ok()?;
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let mut fields = line.split(|&b| b == b':');
        let name = fields.next()?;
        if name != username {
            continue;
        }
        let _pw = fields.next()?;
        let uid = parse_pos_u64(fields.next()?).and_then(|v| u32::try_from(v).ok())?;
        let gid = parse_pos_u64(fields.next()?).and_then(|v| u32::try_from(v).ok())?;
        let _gecos = fields.next()?;
        let home = fields.next().unwrap_or(b"/");
        let shell = fields.next().unwrap_or(b"/bin/sh");
        return Some((
            uid,
            gid,
            if home.is_empty() { b"/".to_vec() } else { home.to_vec() },
            if shell.is_empty() { b"/bin/sh".to_vec() } else { shell.to_vec() },
        ));
    }
    None
}

fn daemon_lookup_group_gid(sys: &dyn Sys, group: &[u8]) -> Option<u32> {
    if group.is_empty() {
        return None;
    }
    if let Ok(raw) = sys.read_file(b"/etc/group") {
        for line in raw.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let mut fields = line.split(|&b| b == b':');
            if fields.next() == Some(group) {
                let _pw = fields.next();
                if let Some(gid) = fields.next().and_then(parse_pos_u64).and_then(|v| u32::try_from(v).ok()) {
                    return Some(gid);
                }
            }
        }
    }
    parse_pos_u64(group).and_then(|v| u32::try_from(v).ok())
}

fn inetd_parse_user_group(sys: &dyn Sys, spec: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    if spec.is_empty() {
        return None;
    }
    let split_pos = spec.iter().position(|&b| b == b':' || b == b'.');
    let (user_part, group_part) = match split_pos {
        Some(pos) => (&spec[..pos], Some(&spec[pos + 1..])),
        None => (spec, None),
    };
    let (uid, default_gid) = if let Some((u, g, _, _)) = daemon_lookup_passwd_user(sys, user_part) {
        (u, g)
    } else if let Some(u) = parse_pos_u64(user_part).and_then(|v| u32::try_from(v).ok()) {
        (u, u)
    } else {
        return None;
    };
    let gid = match group_part {
        Some(gp) if !gp.is_empty() => daemon_lookup_group_gid(sys, gp)?,
        _ => default_gid,
    };
    Some((user_part.to_vec(), uid, gid))
}

fn drop_privileges_fail_closed(sys: &mut dyn Sys, user: &[u8], uid: u32, gid: u32) -> Result<(), i32> {
    if sys.geteuid() == 0 {
        let supp = crate::shadow::collect_user_supp_gids(sys, None, user, gid).map_err(|_| 1)?;
        match sys.setgroups(&supp) {
            Ok(()) => {}
            Err(38) => {}
            Err(e) => return Err(e),
        }
        match sys.setresgid_ids(gid, gid, gid) {
            Ok(()) => {}
            Err(38) => sys.setgid(gid)?,
            Err(e) => return Err(e),
        }
        match sys.setresuid_ids(uid, uid, uid) {
            Ok(()) => {}
            Err(38) => sys.setuid(uid)?,
            Err(e) => return Err(e),
        }
        Ok(())
    } else if uid == sys.getuid() && uid == sys.geteuid() && gid == sys.getgid() && gid == sys.getegid() {
        Ok(())
    } else {
        Err(1)
    }
}

#[allow(clippy::too_many_arguments)]
fn fork_exec_as_user_stdio(
    sys: &mut dyn Sys,
    user: &[u8],
    uid: u32,
    gid: u32,
    home: &[u8],
    shell: &[u8],
    prog: &[u8],
    argv: &[&[u8]],
    stdin_data: Option<&[u8]>,
) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
    let in_pipe = match sys.pipe_cloexec() {
        Ok(p) => p,
        Err(38) => {
            return sys.fork_exec_stdio(prog, argv, None, stdin_data, true, true, None);
        }
        Err(e) => return Err(e),
    };
    let out_pipe = match sys.pipe_cloexec() {
        Ok(p) => p,
        Err(e) => {
            let _ = sys.close_fd(in_pipe.0);
            let _ = sys.close_fd(in_pipe.1);
            return Err(e);
        }
    };
    let err_pipe = match sys.pipe_cloexec() {
        Ok(p) => p,
        Err(e) => {
            let _ = sys.close_fd(in_pipe.0);
            let _ = sys.close_fd(in_pipe.1);
            let _ = sys.close_fd(out_pipe.0);
            let _ = sys.close_fd(out_pipe.1);
            return Err(e);
        }
    };

    match sys.fork_process() {
        Ok(0) => {
            let _ = sys.close_fd(in_pipe.1);
            let _ = sys.close_fd(out_pipe.0);
            let _ = sys.close_fd(err_pipe.0);
            let _ = sys.dup2_fd(in_pipe.0, 0);
            let _ = sys.dup2_fd(out_pipe.1, 1);
            let _ = sys.dup2_fd(err_pipe.1, 2);
            if in_pipe.0 > 2 {
                let _ = sys.close_fd(in_pipe.0);
            }
            if out_pipe.1 > 2 {
                let _ = sys.close_fd(out_pipe.1);
            }
            if err_pipe.1 > 2 {
                let _ = sys.close_fd(err_pipe.1);
            }
            if drop_privileges_fail_closed(sys, user, uid, gid).is_err() {
                let _ = sys.exit_process(126);
            }
            if !home.is_empty() {
                let _ = sys.chdir(home);
            }
            let eff_shell = if shell.is_empty() { b"/bin/sh".as_slice() } else { shell };
            let eff_home = if home.is_empty() { b"/".as_slice() } else { home };
            let env: [(&[u8], &[u8]); 5] = [
                (b"HOME", eff_home),
                (b"USER", user),
                (b"LOGNAME", user),
                (b"SHELL", eff_shell),
                (b"PATH", b"/usr/local/bin:/usr/bin:/bin"),
            ];
            let rc = sys.execvp_with_env(prog, argv, &env);
            let _ = sys.exit_process(if rc == 0 { 127 } else { rc });
            Err(127)
        }
        Ok(pid) => {
            let _ = sys.close_fd(in_pipe.0);
            let _ = sys.close_fd(out_pipe.1);
            let _ = sys.close_fd(err_pipe.1);
            if let Some(data) = stdin_data {
                if !data.is_empty() {
                    loop {
                        match sys.write_fd(in_pipe.1, data) {
                            Ok(()) => break,
                            Err(4) => continue,
                            Err(_) => break,
                        }
                    }
                }
            }
            let _ = sys.close_fd(in_pipe.1);

            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut out_open = true;
            let mut err_open = true;
            let mut buf = [0u8; 4096];
            while out_open || err_open {
                let mut pfds = Vec::new();
                if out_open {
                    pfds.push((out_pipe.0, POLLIN, 0i16));
                }
                if err_open {
                    pfds.push((err_pipe.0, POLLIN, 0i16));
                }
                let _ = sys.net_poll_fds(&mut pfds, 200);
                for (fd, _, rev) in pfds {
                    if (rev & (POLLIN | POLLHUP | POLLERR)) == 0 {
                        continue;
                    }
                    match sys.read_fd(fd, &mut buf) {
                        Ok(0) | Err(_) => {
                            if fd == out_pipe.0 {
                                out_open = false;
                            } else {
                                err_open = false;
                            }
                        }
                        Ok(n) => {
                            if fd == out_pipe.0 {
                                out.extend_from_slice(&buf[..n]);
                            } else {
                                err.extend_from_slice(&buf[..n]);
                            }
                        }
                    }
                }
            }
            let _ = sys.close_fd(out_pipe.0);
            let _ = sys.close_fd(err_pipe.0);
            let code = match sys.wait_pid_status(pid, false) {
                Ok(Some(ws)) => {
                    if (ws & 0x7f) == 0 {
                        (ws >> 8) & 0xff
                    } else {
                        128 + (ws & 0x7f)
                    }
                }
                _ => 1,
            };
            Ok((code, out, err))
        }
        Err(38) => {
            let _ = sys.close_fd(in_pipe.0);
            let _ = sys.close_fd(in_pipe.1);
            let _ = sys.close_fd(out_pipe.0);
            let _ = sys.close_fd(out_pipe.1);
            let _ = sys.close_fd(err_pipe.0);
            let _ = sys.close_fd(err_pipe.1);
            sys.fork_exec_stdio(prog, argv, None, stdin_data, true, true, None)
        }
        Err(e) => {
            let _ = sys.close_fd(in_pipe.0);
            let _ = sys.close_fd(in_pipe.1);
            let _ = sys.close_fd(out_pipe.0);
            let _ = sys.close_fd(out_pipe.1);
            let _ = sys.close_fd(err_pipe.0);
            let _ = sys.close_fd(err_pipe.1);
            Err(e)
        }
    }
}

fn ftpd_is_disallowed_user(sys: &dyn Sys, username: &[u8]) -> bool {
    let Ok(data) = sys.read_file(b"/etc/ftpusers") else {
        return false;
    };
    for raw in data.split(|&b| b == b'\n') {
        let line = raw
            .strip_suffix(b"\r")
            .unwrap_or(raw)
            .split(|&b| b == b'#')
            .next()
            .unwrap_or(b"")
            .trim_ascii();
        if !line.is_empty() && line == username {
            return true;
        }
    }
    false
}

fn ftpd_resolve_path(anon_root: Option<&[u8]>, cwd: &[u8], arg: &[u8]) -> Vec<u8> {
    let vpath = normalize_lexical_path(cwd, arg);
    if let Some(root) = anon_root {
        let rel = vpath.strip_prefix(b"/").unwrap_or(&vpath);
        if rel.is_empty() {
            root.to_vec()
        } else {
            path_join(root, rel)
        }
    } else {
        vpath
    }
}

fn ftpd_write_reply(sys: &mut dyn Sys, fd: i32, line: &[u8]) -> Result<(), i32> {
    let mut msg = line.to_vec();
    if !msg.ends_with(b"\r\n") {
        msg.extend_from_slice(b"\r\n");
    }
    sock_write_all(sys, fd, &msg)
}

fn ftpd_serve_session(
    sys: &mut dyn Sys,
    ctrl_fd: i32,
    ctrl_peer_ip: Option<IpAddr>,
    anon_only: bool,
    no_version: bool,
    timeout_sec: u64,
) {
    let nodename = sys
        .uname()
        .map(|u| String::from_utf8_lossy(&u.nodename).into_owned())
        .unwrap_or_else(|_| String::from("localhost"));
    let banner = if no_version {
        format!("220 {nodename} FTP server ready.\r\n")
    } else {
        format!("220 {nodename} FTP server (GNU inetutils 2.8) ready.\r\n")
    };
    if sock_write_all(sys, ctrl_fd, banner.as_bytes()).is_err() {
        return;
    }

    let mut reader = LineSockReader::new(ctrl_fd);
    let mut cwd = sys.getcwd().unwrap_or_else(|_| b"/".to_vec());
    let mut anon_root: Option<Vec<u8>> = None;
    let mut user: Option<Vec<u8>> = None;
    let mut logged_in = false;
    let mut is_binary = false;
    let mut pasv_listener: Option<i32> = None;
    let mut active_peer: Option<(IpAddr, u16)> = None;
    let mut rename_from: Option<Vec<u8>> = None;
    let timeout_ms = (timeout_sec.max(1) * 1000).min(300_000) as i32;

    loop {
        let line = match reader.read_line(sys, timeout_ms) {
            Ok(Some(l)) => l,
            _ => break,
        };
        let (verb_raw, arg_raw) = match line.iter().position(|b| b.is_ascii_whitespace()) {
            Some(idx) => (&line[..idx], line[idx + 1..].trim_ascii()),
            None => (line.as_slice(), b"".as_slice()),
        };
        let verb = verb_raw.to_ascii_uppercase();

        match verb.as_slice() {
            b"QUIT" => {
                let _ = ftpd_write_reply(sys, ctrl_fd, b"221 Goodbye.");
                break;
            }
            b"NOOP" => {
                let _ = ftpd_write_reply(sys, ctrl_fd, b"200 NOOP command successful.");
            }
            b"SYST" => {
                let _ = ftpd_write_reply(sys, ctrl_fd, b"215 UNIX Type: L8");
            }
            b"FEAT" => {
                let _ = sock_write_all(
                    sys,
                    ctrl_fd,
                    b"211-Features:\r\n EPSV\r\n EPRT\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End\r\n",
                );
            }
            b"USER" => {
                if arg_raw.is_empty() {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"501 Syntax error in parameters.");
                } else {
                    user = Some(arg_raw.to_vec());
                    logged_in = false;
                    let msg = format!("331 Password required for {}.", String::from_utf8_lossy(arg_raw));
                    let _ = ftpd_write_reply(sys, ctrl_fd, msg.as_bytes());
                }
            }
            b"PASS" => {
                let Some(ref u) = user else {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"503 Login with USER first.");
                    continue;
                };
                if logged_in {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"230 Already logged in.");
                    continue;
                }
                let is_anon = u.eq_ignore_ascii_case(b"anonymous") || u.eq_ignore_ascii_case(b"ftp");
                if (anon_only && !is_anon) || ftpd_is_disallowed_user(sys, u) {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"530 Login incorrect.");
                    continue;
                }
                if is_anon {
                    let Some((uid, gid, home, _)) = daemon_lookup_passwd_user(sys, b"ftp")
                        .or_else(|| daemon_lookup_passwd_user(sys, b"anonymous"))
                    else {
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"530 Login incorrect.");
                        continue;
                    };
                    if sys.geteuid() == 0 {
                        if sys.chroot_dir(&home).is_err() || sys.chdir(b"/").is_err() {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"530 Login incorrect.");
                            continue;
                        }
                        if drop_privileges_fail_closed(sys, b"ftp", uid, gid).is_err() {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"530 Login incorrect.");
                            continue;
                        }
                        anon_root = None;
                        cwd = b"/".to_vec();
                    } else if drop_privileges_fail_closed(sys, b"ftp", uid, gid).is_ok() {
                        anon_root = Some(home);
                        cwd = b"/".to_vec();
                    } else {
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"530 Login incorrect.");
                        continue;
                    }
                    logged_in = true;
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"230 Guest login ok, access restrictions apply.");
                } else {
                    let Ok((uid, gid, home, _shell)) =
                        crate::shadow::verify_user_password(sys, None, u, arg_raw)
                    else {
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"530 Login incorrect.");
                        continue;
                    };
                    if drop_privileges_fail_closed(sys, u, uid, gid).is_err() {
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"530 Login incorrect.");
                        continue;
                    }
                    anon_root = None;
                    cwd = if home.is_empty() { b"/".to_vec() } else { home };
                    let _ = sys.chdir(&cwd);
                    logged_in = true;
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"230 User logged in, proceed.");
                }
            }
            b"TYPE" => {
                let up = arg_raw.to_ascii_uppercase();
                if up.starts_with(b"I") || up.starts_with(b"L") {
                    is_binary = true;
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"200 Type set to I.");
                } else if up.starts_with(b"A") {
                    is_binary = false;
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"200 Type set to A.");
                } else {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"504 Command not implemented for that parameter.");
                }
            }
            b"MODE" => {
                if arg_raw.eq_ignore_ascii_case(b"S") {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"200 Mode set to S.");
                } else {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"504 Unimplemented MODE type.");
                }
            }
            b"STRU" => {
                if arg_raw.eq_ignore_ascii_case(b"F") {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"200 Structure set to F.");
                } else {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"504 Unimplemented STRU type.");
                }
            }
            _ => {
                if !logged_in {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"530 Please login with USER and PASS.");
                    continue;
                }
                match verb.as_slice() {
                    b"PWD" | b"XPWD" => {
                        let msg = format!("257 \"{}\" is current directory.", String::from_utf8_lossy(&cwd));
                        let _ = ftpd_write_reply(sys, ctrl_fd, msg.as_bytes());
                    }
                    b"CWD" | b"XCWD" => {
                        let next_cwd = normalize_lexical_path(&cwd, arg_raw);
                        let target = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                        if sys.read_dir(&target).is_ok()
                            || sys.stat(&target, true).map(|s| (s.mode & 0o170000) == 0o040000).unwrap_or(false)
                        {
                            cwd = next_cwd;
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"250 Directory successfully changed.");
                        } else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Failed to change directory.");
                        }
                    }
                    b"CDUP" | b"XCUP" => {
                        cwd = normalize_lexical_path(&cwd, b"..");
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"250 Directory successfully changed.");
                    }
                    b"PASV" => {
                        if let Some(old) = pasv_listener.take() {
                            let _ = sys.close_fd(old);
                        }
                        active_peer = None;
                        match tcp_listen_v4(sys, [127, 0, 0, 1], 0, 1) {
                            Ok((lfd, lport)) => {
                                pasv_listener = Some(lfd);
                                let msg = format!(
                                    "227 Entering Passive Mode (127,0,0,1,{},{}).",
                                    lport >> 8,
                                    lport & 0xff
                                );
                                let _ = ftpd_write_reply(sys, ctrl_fd, msg.as_bytes());
                            }
                            Err(_) => {
                                let _ = ftpd_write_reply(sys, ctrl_fd, b"425 Cannot open passive connection.");
                            }
                        }
                    }
                    b"EPSV" => {
                        if let Some(old) = pasv_listener.take() {
                            let _ = sys.close_fd(old);
                        }
                        active_peer = None;
                        match tcp_listen_v4(sys, [127, 0, 0, 1], 0, 1) {
                            Ok((lfd, lport)) => {
                                pasv_listener = Some(lfd);
                                let msg = format!("229 Entering Extended Passive Mode (|||{lport}|).");
                                let _ = ftpd_write_reply(sys, ctrl_fd, msg.as_bytes());
                            }
                            Err(_) => {
                                let _ = ftpd_write_reply(sys, ctrl_fd, b"425 Cannot open passive connection.");
                            }
                        }
                    }
                    b"PORT" => {
                        if let Some(old) = pasv_listener.take() {
                            let _ = sys.close_fd(old);
                        }
                        active_peer = None;
                        let nums: Vec<u8> = arg_raw
                            .split(|&b| b == b',')
                            .filter_map(|t| parse_pos_u64(t.trim_ascii()).filter(|&n| n <= 255).map(|n| n as u8))
                            .collect();
                        if nums.len() == 6 {
                            let ip = IpAddr::V4([nums[0], nums[1], nums[2], nums[3]]);
                            let port = ((nums[4] as u16) << 8) | (nums[5] as u16);
                            let peer_ok = ctrl_peer_ip.is_none_or(|expected| expected == ip);
                            if port < 1024 || !peer_ok {
                                let _ = ftpd_write_reply(sys, ctrl_fd, b"500 Illegal PORT command.");
                            } else {
                                active_peer = Some((ip, port));
                                let _ = ftpd_write_reply(sys, ctrl_fd, b"200 PORT command successful.");
                            }
                        } else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"501 Invalid PORT argument.");
                        }
                    }
                    b"EPRT" => {
                        if let Some(old) = pasv_listener.take() {
                            let _ = sys.close_fd(old);
                        }
                        active_peer = None;
                        if arg_raw.len() >= 4 {
                            let delim = arg_raw[0];
                            let parts: Vec<&[u8]> = arg_raw.split(|&b| b == delim).collect();
                            if parts.len() >= 4 {
                                if let (Some(ip), Some(port)) =
                                    (parse_ip_literal(parts[2]), parse_nz_port_u16(parts[3]))
                                {
                                    let peer_ok = ctrl_peer_ip.is_none_or(|expected| expected == ip);
                                    if port < 1024 || !peer_ok {
                                        let _ = ftpd_write_reply(sys, ctrl_fd, b"500 Illegal EPRT command.");
                                    } else {
                                        active_peer = Some((ip, port));
                                        let _ = ftpd_write_reply(sys, ctrl_fd, b"200 EPRT command successful.");
                                    }
                                    continue;
                                }
                            }
                        }
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"501 Invalid EPRT argument.");
                    }
                    b"SIZE" => {
                        let target = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                        match sys.stat(&target, true) {
                            Ok(st) => {
                                let msg = format!("213 {}", st.size);
                                let _ = ftpd_write_reply(sys, ctrl_fd, msg.as_bytes());
                            }
                            Err(_) => {
                                let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Could not get file size.");
                            }
                        }
                    }
                    b"DELE" => {
                        let target = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                        if sys.unlink(&target).is_ok() {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"250 File deleted.");
                        } else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Delete operation failed.");
                        }
                    }
                    b"MKD" | b"XMKD" => {
                        let target = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                        if sys.mkdir(&target, 0o755).is_ok() {
                            let msg = format!("257 \"{}\" created.", String::from_utf8_lossy(&target));
                            let _ = ftpd_write_reply(sys, ctrl_fd, msg.as_bytes());
                        } else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Create directory failed.");
                        }
                    }
                    b"RMD" | b"XRMD" => {
                        let target = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                        if sys.rmdir(&target).is_ok() {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"250 Remove directory ok.");
                        } else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Remove directory failed.");
                        }
                    }
                    b"RNFR" => {
                        let target = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                        if sys.stat(&target, false).is_ok() {
                            rename_from = Some(target);
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"350 Ready for RNTO.");
                        } else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"550 File not found.");
                        }
                    }
                    b"RNTO" => {
                        if let Some(from) = rename_from.take() {
                            let to = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                            if sys.rename_noreplace(&from, &to, false).is_ok() {
                                let _ = ftpd_write_reply(sys, ctrl_fd, b"250 Rename successful.");
                            } else {
                                let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Rename failed.");
                            }
                        } else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"503 RNFR required first.");
                        }
                    }
                    b"LIST" | b"NLST" => {
                        let target = if arg_raw.is_empty() || arg_raw.starts_with(b"-") {
                            ftpd_resolve_path(anon_root.as_deref(), &cwd, b"")
                        } else {
                            ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw)
                        };
                        let Ok(entries) = sys.read_dir(&target) else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Failed to list directory.");
                            continue;
                        };
                        let Some(dfd) = ftpd_open_data(sys, ctrl_fd, &mut pasv_listener, &mut active_peer) else {
                            continue;
                        };
                        let mut listing = Vec::new();
                        for (name, dtype) in entries {
                            if name == b"." || name == b".." {
                                continue;
                            }
                            if verb.as_slice() == b"NLST" {
                                listing.extend_from_slice(&name);
                                listing.extend_from_slice(b"\r\n");
                            } else {
                                let full = path_join(&target, &name);
                                let st = sys.stat(&full, false).unwrap_or_default();
                                let kind_ch = if dtype == 4 || (st.mode & 0o170000) == 0o040000 {
                                    'd'
                                } else {
                                    '-'
                                };
                                let line = format!(
                                    "{kind_ch}rwxr-xr-x 1 owner group {:8} Jan 01 00:00 {}\r\n",
                                    st.size,
                                    String::from_utf8_lossy(&name)
                                );
                                listing.extend_from_slice(line.as_bytes());
                            }
                        }
                        let _ = sock_write_all(sys, dfd, &listing);
                        let _ = sys.close_fd(dfd);
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"226 Directory send OK.");
                    }
                    b"RETR" => {
                        let target = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                        let Ok(raw) = sys.read_file(&target) else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Failed to open file.");
                            continue;
                        };
                        let Some(dfd) = ftpd_open_data(sys, ctrl_fd, &mut pasv_listener, &mut active_peer) else {
                            continue;
                        };
                        let wire = if is_binary { raw } else { unix_to_netascii(&raw) };
                        let _ = sock_write_all(sys, dfd, &wire);
                        let _ = sys.close_fd(dfd);
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"226 Transfer complete.");
                    }
                    b"STOR" | b"APPE" => {
                        let target = ftpd_resolve_path(anon_root.as_deref(), &cwd, arg_raw);
                        let is_appe = verb.as_slice() == b"APPE";
                        let out_fd = match sys.open_write_target(&target, is_appe) {
                            Ok(fd) => fd,
                            Err(_) => {
                                let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Could not open file for writing.");
                                continue;
                            }
                        };
                        let Some(dfd) = ftpd_open_data(sys, ctrl_fd, &mut pasv_listener, &mut active_peer) else {
                            let _ = sys.close_fd(out_fd);
                            continue;
                        };
                        let mut buf = [0u8; 4096];
                        let mut pending_cr = false;
                        let mut io_ok = true;
                        loop {
                            match sock_read_with_timeout(sys, dfd, &mut buf, 5000) {
                                Ok(0) => break,
                                Ok(n) => {
                                    let chunk = &buf[..n];
                                    let wr = if is_binary {
                                        sys.write_fd(out_fd, chunk)
                                    } else {
                                        let mut out = Vec::with_capacity(n + 1);
                                        for &b in chunk {
                                            if pending_cr {
                                                if b == b'\n' {
                                                    out.push(b'\n');
                                                } else if b == 0 {
                                                    out.push(b'\r');
                                                } else {
                                                    out.push(b'\r');
                                                    if b == b'\r' {
                                                        continue;
                                                    }
                                                    out.push(b);
                                                }
                                                pending_cr = false;
                                            } else if b == b'\r' {
                                                pending_cr = true;
                                            } else {
                                                out.push(b);
                                            }
                                        }
                                        if out.is_empty() {
                                            Ok(())
                                        } else {
                                            sys.write_fd(out_fd, &out)
                                        }
                                    };
                                    if wr.is_err() {
                                        io_ok = false;
                                        break;
                                    }
                                }
                                Err(_) => {
                                    io_ok = false;
                                    break;
                                }
                            }
                        }
                        let _ = sys.close_fd(dfd);
                        if io_ok && pending_cr && !is_binary && sys.write_fd(out_fd, b"\r").is_err() {
                            io_ok = false;
                        }
                        if sys.close_fd(out_fd).is_err() {
                            io_ok = false;
                        }
                        if io_ok {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"226 Transfer complete.");
                        } else {
                            let _ = ftpd_write_reply(sys, ctrl_fd, b"550 Could not write file.");
                        }
                    }
                    _ => {
                        let _ = ftpd_write_reply(sys, ctrl_fd, b"502 Command not implemented.");
                    }
                }
            }
        }
    }

    if let Some(lfd) = pasv_listener {
        let _ = sys.close_fd(lfd);
    }
}

fn ftpd_open_data(
    sys: &mut dyn Sys,
    ctrl_fd: i32,
    pasv_listener: &mut Option<i32>,
    active_peer: &mut Option<(IpAddr, u16)>,
) -> Option<i32> {
    if let Some(lfd) = pasv_listener.take() {
        let _ = ftpd_write_reply(sys, ctrl_fd, b"150 Opening data connection.");
        match sys.net_accept(lfd, 5000) {
            Ok((dfd, _, _)) => {
                let _ = sys.close_fd(lfd);
                return Some(dfd);
            }
            Err(_) => {
                let _ = sys.close_fd(lfd);
                let _ = ftpd_write_reply(sys, ctrl_fd, b"425 Failed to establish connection.");
                return None;
            }
        }
    }
    if let Some((ip, port)) = active_peer.take() {
        let _ = ftpd_write_reply(sys, ctrl_fd, b"150 Opening data connection.");
        let fd = match ip {
            IpAddr::V4(v4) => {
                let Ok(fd) = sys.net_socket(AF_INET, SOCK_STREAM, 0) else {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"425 Failed to open socket.");
                    return None;
                };
                if sys.net_connect_v4(fd, SockAddrIn4 { ip: v4, port }, 5000).is_err() {
                    let _ = sys.close_fd(fd);
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"425 Failed to connect.");
                    return None;
                }
                fd
            }
            IpAddr::V6(v6) => {
                let Ok(fd) = sys.net_socket(AF_INET6, SOCK_STREAM, 0) else {
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"425 Failed to open socket.");
                    return None;
                };
                if sys
                    .net_connect_v6(
                        fd,
                        SockAddrIn6 {
                            ip: v6,
                            port,
                            flowinfo: 0,
                            scope_id: 0,
                        },
                        5000,
                    )
                    .is_err()
                {
                    let _ = sys.close_fd(fd);
                    let _ = ftpd_write_reply(sys, ctrl_fd, b"425 Failed to connect.");
                    return None;
                }
                fd
            }
        };
        return Some(fd);
    }
    let _ = ftpd_write_reply(sys, ctrl_fd, b"425 Use PORT or PASV first.");
    None
}

fn applet_ftpd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    _pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut daemon = false;
    let mut port: u16 = 21;
    let mut anon_only = false;
    let mut no_version = false;
    let mut timeout_sec = 900u64;
    let mut ipv6 = false;

    for (k, v) in opts {
        match k.as_slice() {
            b"D" | b"daemon" => daemon = true,
            b"A" | b"anonymous-only" => anon_only = true,
            b"q" | b"no-version" => no_version = true,
            b"6" | b"ipv6" => ipv6 = true,
            b"p" | b"pidfile" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_port_u16(val) {
                        port = p;
                    }
                }
            }
            b"t" | b"timeout" => {
                if let Some(val) = v {
                    if let Some(t) = parse_pos_u64(val) {
                        timeout_sec = t;
                    }
                }
            }
            _ => {}
        }
    }

    if !daemon {
        ftpd_serve_session(sys, 0, None, anon_only, no_version, timeout_sec);
        return 0;
    }

    let (lfd, _) = if ipv6 {
        match tcp_listen_v6(sys, [0; 16], port, 16) {
            Ok(s) => s,
            Err(e) => return simple_err(sys, prog, b"cannot bind FTP listener", e.max(1)),
        }
    } else {
        match tcp_listen_v4(sys, [0, 0, 0, 0], port, 16) {
            Ok(s) => s,
            Err(e) => return simple_err(sys, prog, b"cannot bind FTP listener", e.max(1)),
        }
    };

    loop {
        while matches!(sys.wait_pid_status(-1, true), Ok(Some(_))) {}
        match sys.net_accept(lfd, 5000) {
            Ok((cfd, peer_ip_bytes, _)) => {
                let ctrl_peer_ip = parse_ip_literal(&peer_ip_bytes);
                match sys.fork_process() {
                    Ok(0) => {
                        let _ = sys.close_fd(lfd);
                        ftpd_serve_session(sys, cfd, ctrl_peer_ip, anon_only, no_version, timeout_sec);
                        let _ = sys.close_fd(cfd);
                        let _ = sys.exit_process(0);
                        return 0;
                    }
                    Ok(_) => {
                        let _ = sys.close_fd(cfd);
                    }
                    Err(38) => {
                        ftpd_serve_session(sys, cfd, ctrl_peer_ip, anon_only, no_version, timeout_sec);
                        let _ = sys.close_fd(cfd);
                    }
                    Err(_) => {
                        let _ = sys.close_fd(cfd);
                    }
                }
            }
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }
    let _ = sys.close_fd(lfd);
    0
}

// ============================================================================
// 7. telnet & telnetd (RFC 854)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum NvtParseMode {
    Data,
    Iac,
    Negotiate(u8),
    SubnegOpt,
    SubnegData,
    SubnegIac,
}

struct TelnetNvtState {
    mode: NvtParseMode,
    subneg_opt: u8,
    subneg_buf: Vec<u8>,
    is_server: bool,
    binary_mode: bool,
    user: Option<Vec<u8>>,
    term_type: Vec<u8>,
    cols: u16,
    rows: u16,
    remote_ttype: Option<Vec<u8>>,
    remote_naws: Option<(u16, u16)>,
    remote_echo: bool,
    remote_sga: bool,
}

impl TelnetNvtState {
    fn new_client(binary_mode: bool, user: Option<Vec<u8>>, cols: u16, rows: u16) -> Self {
        Self {
            mode: NvtParseMode::Data,
            subneg_opt: 0,
            subneg_buf: Vec::new(),
            is_server: false,
            binary_mode,
            user,
            term_type: b"xterm".to_vec(),
            cols,
            rows,
            remote_ttype: None,
            remote_naws: None,
            remote_echo: false,
            remote_sga: false,
        }
    }

    fn new_server() -> Self {
        Self {
            mode: NvtParseMode::Data,
            subneg_opt: 0,
            subneg_buf: Vec::new(),
            is_server: true,
            binary_mode: false,
            user: None,
            term_type: b"xterm".to_vec(),
            cols: 80,
            rows: 24,
            remote_ttype: None,
            remote_naws: None,
            remote_echo: false,
            remote_sga: false,
        }
    }

    fn feed_wire(&mut self, bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut plain = Vec::new();
        let mut replies = Vec::new();
        for &b in bytes {
            match self.mode {
                NvtParseMode::Data => {
                    if b == TELNET_IAC {
                        self.mode = NvtParseMode::Iac;
                    } else {
                        plain.push(b);
                    }
                }
                NvtParseMode::Iac => match b {
                    TELNET_IAC => {
                        plain.push(TELNET_IAC);
                        self.mode = NvtParseMode::Data;
                    }
                    TELNET_WILL | TELNET_WONT | TELNET_DO | TELNET_DONT => {
                        self.mode = NvtParseMode::Negotiate(b);
                    }
                    TELNET_SB => {
                        self.subneg_buf.clear();
                        self.mode = NvtParseMode::SubnegOpt;
                    }
                    TELNET_NOP | TELNET_DM | TELNET_BRK | TELNET_IP | TELNET_AO | TELNET_AYT
                    | TELNET_EC | TELNET_EL | TELNET_GA | TELNET_SE => {
                        if self.is_server && b == TELNET_AYT {
                            replies.extend_from_slice(b"\r\n[Yes]\r\n");
                        }
                        self.mode = NvtParseMode::Data;
                    }
                    _ => {
                        self.mode = NvtParseMode::Data;
                    }
                },
                NvtParseMode::Negotiate(cmd) => {
                    self.handle_negotiate(cmd, b, &mut replies);
                    self.mode = NvtParseMode::Data;
                }
                NvtParseMode::SubnegOpt => {
                    self.subneg_opt = b;
                    self.subneg_buf.clear();
                    self.mode = NvtParseMode::SubnegData;
                }
                NvtParseMode::SubnegData => {
                    if b == TELNET_IAC {
                        self.mode = NvtParseMode::SubnegIac;
                    } else if self.subneg_buf.len() < 1024 {
                        self.subneg_buf.push(b);
                    }
                }
                NvtParseMode::SubnegIac => {
                    if b == TELNET_SE {
                        self.handle_subneg(&mut replies);
                        self.mode = NvtParseMode::Data;
                    } else if b == TELNET_IAC {
                        if self.subneg_buf.len() < 1024 {
                            self.subneg_buf.push(TELNET_IAC);
                        }
                        self.mode = NvtParseMode::SubnegData;
                    } else {
                        self.mode = NvtParseMode::Data;
                    }
                }
            }
        }
        (plain, replies)
    }

    fn handle_negotiate(&mut self, cmd: u8, opt: u8, replies: &mut Vec<u8>) {
        match (self.is_server, cmd, opt) {
            (false, TELNET_WILL, TELOPT_ECHO) => {
                self.remote_echo = true;
                replies.extend_from_slice(&[TELNET_IAC, TELNET_DO, TELOPT_ECHO]);
            }
            (false, TELNET_WONT, TELOPT_ECHO) => {
                self.remote_echo = false;
                replies.extend_from_slice(&[TELNET_IAC, TELNET_DONT, TELOPT_ECHO]);
            }
            (false, TELNET_WILL, TELOPT_SGA) => {
                self.remote_sga = true;
                replies.extend_from_slice(&[TELNET_IAC, TELNET_DO, TELOPT_SGA]);
            }
            (false, TELNET_DO, TELOPT_TTYPE) => {
                replies.extend_from_slice(&[TELNET_IAC, TELNET_WILL, TELOPT_TTYPE]);
            }
            (false, TELNET_DO, TELOPT_NAWS) => {
                replies.extend_from_slice(&[TELNET_IAC, TELNET_WILL, TELOPT_NAWS]);
                replies.extend_from_slice(&[TELNET_IAC, TELNET_SB, TELOPT_NAWS]);
                replies.extend_from_slice(&self.cols.to_be_bytes());
                replies.extend_from_slice(&self.rows.to_be_bytes());
                replies.extend_from_slice(&[TELNET_IAC, TELNET_SE]);
            }
            (false, TELNET_DO, TELOPT_NEW_ENVIRON) => {
                if self.user.is_some() {
                    replies.extend_from_slice(&[TELNET_IAC, TELNET_WILL, TELOPT_NEW_ENVIRON]);
                } else {
                    replies.extend_from_slice(&[TELNET_IAC, TELNET_WONT, TELOPT_NEW_ENVIRON]);
                }
            }
            (false, TELNET_DO, TELOPT_BINARY) if self.binary_mode => {
                replies.extend_from_slice(&[TELNET_IAC, TELNET_WILL, TELOPT_BINARY]);
            }
            (false, TELNET_WILL, TELOPT_BINARY) if self.binary_mode => {
                replies.extend_from_slice(&[TELNET_IAC, TELNET_DO, TELOPT_BINARY]);
            }
            (true, TELNET_WILL, TELOPT_TTYPE) => {
                replies.extend_from_slice(&[
                    TELNET_IAC, TELNET_SB, TELOPT_TTYPE, 1, TELNET_IAC, TELNET_SE,
                ]);
            }
            (true, TELNET_WILL, TELOPT_NEW_ENVIRON) => {
                replies.extend_from_slice(&[
                    TELNET_IAC, TELNET_SB, TELOPT_NEW_ENVIRON, 1, TELNET_IAC, TELNET_SE,
                ]);
            }
            (true, TELNET_WILL, TELOPT_NAWS) | (true, TELNET_DO, TELOPT_ECHO | TELOPT_SGA) => {}
            (_, TELNET_WILL, _) => {
                replies.extend_from_slice(&[TELNET_IAC, TELNET_DONT, opt]);
            }
            (_, TELNET_DO, _) => {
                replies.extend_from_slice(&[TELNET_IAC, TELNET_WONT, opt]);
            }
            _ => {}
        }
    }

    fn handle_subneg(&mut self, replies: &mut Vec<u8>) {
        match (self.is_server, self.subneg_opt) {
            (false, TELOPT_TTYPE) => {
                if self.subneg_buf.first() == Some(&1) {
                    replies.extend_from_slice(&[TELNET_IAC, TELNET_SB, TELOPT_TTYPE, 0]);
                    replies.extend_from_slice(&self.term_type);
                    replies.extend_from_slice(&[TELNET_IAC, TELNET_SE]);
                }
            }
            (false, TELOPT_NEW_ENVIRON) => {
                if self.subneg_buf.first() == Some(&1) {
                    if let Some(ref u) = self.user {
                        replies.extend_from_slice(&[TELNET_IAC, TELNET_SB, TELOPT_NEW_ENVIRON, 0, 0]);
                        replies.extend_from_slice(b"USER");
                        replies.push(1);
                        replies.extend_from_slice(u);
                        replies.extend_from_slice(&[TELNET_IAC, TELNET_SE]);
                    }
                }
            }
            (true, TELOPT_TTYPE) => {
                if self.subneg_buf.first() == Some(&0) && self.subneg_buf.len() > 1 {
                    self.remote_ttype = Some(self.subneg_buf[1..].to_vec());
                }
            }
            (true, TELOPT_NAWS) => {
                if self.subneg_buf.len() >= 4 {
                    let c = u16::from_be_bytes([self.subneg_buf[0], self.subneg_buf[1]]);
                    let r = u16::from_be_bytes([self.subneg_buf[2], self.subneg_buf[3]]);
                    self.remote_naws = Some((c, r));
                }
            }
            _ => {}
        }
    }
}

fn encode_nvt_data(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        if b == TELNET_IAC {
            out.push(TELNET_IAC);
            out.push(TELNET_IAC);
        } else {
            out.push(b);
        }
    }
    out
}

fn parse_escape_byte(spec: &[u8]) -> u8 {
    if spec.starts_with(b"^") && spec.len() >= 2 {
        spec[1].to_ascii_uppercase() ^ 0x40
    } else if !spec.is_empty() {
        spec[0]
    } else {
        0x1d
    }
}

fn telnet_run_session(
    sys: &mut dyn Sys,
    host: &[u8],
    port: u16,
    family_pref: u8,
    esc_byte: Option<u8>,
    nvt: &mut TelnetNvtState,
) -> i32 {
    let Ok((fd, ip)) = tcp_connect_host(sys, host, port, family_pref, 5000) else {
        return simple_err(sys, b"telnet", b"Unable to connect to remote host", 1);
    };
    let ip_s = String::from_utf8_lossy(&format_ip_addr(ip)).into_owned();
    let msg = format!("Trying {ip_s}...\nConnected to {}.\n", String::from_utf8_lossy(host));
    write_stream(sys, false, msg.as_bytes());
    if let Some(eb) = esc_byte {
        let em = if eb < 32 {
            format!("Escape character is '^{}'.\n", (eb ^ 0x40) as char)
        } else {
            format!("Escape character is '{}'.\n", eb as char)
        };
        write_stream(sys, false, em.as_bytes());
    }

    let mut stdin_eof = false;
    let mut sbuf = [0u8; 4096];
    let mut ibuf = [0u8; 4096];

    loop {
        let mut pfds = Vec::new();
        pfds.push((fd, POLLIN, 0i16));
        if !stdin_eof {
            pfds.push((0, POLLIN, 0i16));
        }
        let poll_res = sys.net_poll_fds(&mut pfds, 200);
        match poll_res {
            Ok(_) => {
                if (pfds[0].2 & (POLLIN | POLLHUP | POLLERR)) != 0 {
                    match sys.read_fd(fd, &mut sbuf) {
                        Ok(0) => {
                            write_stream(sys, false, b"Connection closed by foreign host.\n");
                            break;
                        }
                        Ok(n) => {
                            let (plain, replies) = nvt.feed_wire(&sbuf[..n]);
                            if !replies.is_empty() {
                                let _ = sock_write_all(sys, fd, &replies);
                            }
                            if !plain.is_empty() {
                                write_stream(sys, false, &plain);
                            }
                        }
                        Err(e) if !is_timeout_err(e) => break,
                        Err(_) => {}
                    }
                }
                if !stdin_eof && pfds.len() > 1 && (pfds[1].2 & (POLLIN | POLLHUP | 32)) != 0 {
                    match sys.read_stdin(&mut ibuf) {
                        Ok(0) => {
                            stdin_eof = true;
                        }
                        Ok(n) => {
                            if let Some(eb) = esc_byte {
                                if let Some(ep) = ibuf[..n].iter().position(|&b| b == eb) {
                                    if ep > 0 {
                                        let enc = encode_nvt_data(&ibuf[..ep]);
                                        let _ = sock_write_all(sys, fd, &enc);
                                    }
                                    write_stream(sys, false, b"\ntelnet> ");
                                    break;
                                }
                            }
                            let enc = encode_nvt_data(&ibuf[..n]);
                            if sock_write_all(sys, fd, &enc).is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            stdin_eof = true;
                        }
                    }
                }
            }
            Err(_) => {
                // Fallback when fd 0 is not pollable (e.g. non-tty buffered stdin in mocks)
                if !stdin_eof {
                    match sys.read_stdin(&mut ibuf) {
                        Ok(0) => stdin_eof = true,
                        Ok(n) => {
                            let enc = encode_nvt_data(&ibuf[..n]);
                            let _ = sock_write_all(sys, fd, &enc);
                        }
                        Err(_) => stdin_eof = true,
                    }
                }
                match sock_read_with_timeout(sys, fd, &mut sbuf, 200) {
                    Ok(0) => break,
                    Ok(n) => {
                        let (plain, replies) = nvt.feed_wire(&sbuf[..n]);
                        if !replies.is_empty() {
                            let _ = sock_write_all(sys, fd, &replies);
                        }
                        if !plain.is_empty() {
                            write_stream(sys, false, &plain);
                        }
                    }
                    Err(e) if is_timeout_err(e) => {
                        if stdin_eof {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    let _ = sys.close_fd(fd);
    0
}

fn applet_telnet(
    _prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut user: Option<Vec<u8>> = None;
    let mut esc_byte: Option<u8> = Some(0x1d);
    let mut binary_mode = false;
    let mut family_pref = 0u8;

    for (k, v) in opts {
        match k.as_slice() {
            b"l" | b"user" => user = v.clone(),
            b"e" | b"escape" => {
                if let Some(val) = v {
                    esc_byte = Some(parse_escape_byte(val));
                }
            }
            b"E" | b"no-escape" => esc_byte = None,
            b"8" | b"binary" | b"8bits" | b"L" | b"binary-output" => binary_mode = true,
            b"4" | b"ipv4" => family_pref = 4,
            b"6" | b"ipv6" => family_pref = 6,
            _ => {}
        }
    }

    let (rows, cols) = sys.tiocgwinsz_fd(0).unwrap_or((24, 80));
    let mut nvt = TelnetNvtState::new_client(binary_mode, user, cols, rows);

    if let Some(host) = pos.first() {
        let port = pos
            .get(1)
            .and_then(|p| parse_nz_port_u16(p))
            .unwrap_or(23);
        return telnet_run_session(sys, host, port, family_pref, esc_byte, &mut nvt);
    }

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
        let toks = split_ascii_ws(raw_line);
        let cmd = toks.first().copied().unwrap_or(b"");
        if cmd == b"open" && toks.len() >= 2 {
            let port = toks.get(2).and_then(|p| parse_nz_port_u16(p)).unwrap_or(23);
            return telnet_run_session(sys, toks[1], port, family_pref, esc_byte, &mut nvt);
        }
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

fn telnetd_serve_conn(
    sys: &mut dyn Sys,
    fd: i32,
    no_hostinfo: bool,
    exec_login: Option<&[u8]>,
) {
    let init_negotiation = [
        TELNET_IAC, TELNET_WILL, TELOPT_ECHO,
        TELNET_IAC, TELNET_WILL, TELOPT_SGA,
        TELNET_IAC, TELNET_DO, TELOPT_TTYPE,
        TELNET_IAC, TELNET_DO, TELOPT_NAWS,
        TELNET_IAC, TELNET_DO, TELOPT_NEW_ENVIRON,
    ];
    if sock_write_all(sys, fd, &init_negotiation).is_err() {
        return;
    }
    let mut nvt = TelnetNvtState::new_server();
    if !no_hostinfo {
        let u = sys.uname().ok();
        let sysn = u
            .as_ref()
            .map(|x| String::from_utf8_lossy(&x.sysname).into_owned())
            .unwrap_or_else(|| String::from("Linux"));
        let node = u
            .as_ref()
            .map(|x| String::from_utf8_lossy(&x.nodename).into_owned())
            .unwrap_or_else(|| String::from("localhost"));
        let rel = u
            .as_ref()
            .map(|x| String::from_utf8_lossy(&x.release).into_owned())
            .unwrap_or_else(|| String::from("6.0"));
        let banner = format!("\r\n{sysn} ({node}) ({rel})\r\n\r\n");
        let _ = sock_write_all(sys, fd, &encode_nvt_data(banner.as_bytes()));
    }

    if let Some(prog_cmd) = exec_login {
        let mut sbuf = [0u8; 1024];
        if let Ok(n) = sock_read_with_timeout(sys, fd, &mut sbuf, 200) {
            if n > 0 {
                let (_, replies) = nvt.feed_wire(&sbuf[..n]);
                if !replies.is_empty() {
                    let _ = sock_write_all(sys, fd, &replies);
                }
            }
        }
        let argv = [prog_cmd];
        if let Ok((_, out, err)) = sys.fork_exec_stdio(prog_cmd, &argv, None, None, true, true, None) {
            let _ = sock_write_all(sys, fd, &encode_nvt_data(&out));
            let _ = sock_write_all(sys, fd, &encode_nvt_data(&err));
            return;
        }
    }

    let _ = sock_write_all(sys, fd, b"login: ");
    let mut line_buf = Vec::new();
    let mut pending_user: Option<Vec<u8>> = None;
    let mut auth_ctx: Option<(Vec<u8>, u32, u32, Vec<u8>, Vec<u8>)> = None;
    let mut failed_attempts = 0u32;
    let mut buf = [0u8; 1024];

    loop {
        match sock_read_with_timeout(sys, fd, &mut buf, 5000) {
            Ok(0) => break,
            Ok(n) => {
                let (plain, replies) = nvt.feed_wire(&buf[..n]);
                if !replies.is_empty() {
                    if sock_write_all(sys, fd, &replies).is_err() {
                        break;
                    }
                }
                for b in plain {
                    if b == 0 {
                        continue;
                    }
                    if b == b'\r' || b == b'\n' {
                        let line = core::mem::take(&mut line_buf);
                        if auth_ctx.is_none() {
                            if pending_user.is_none() {
                                let uname = line.trim_ascii();
                                if !uname.is_empty() {
                                    pending_user = Some(uname.to_vec());
                                    let _ = sock_write_all(
                                        sys,
                                        fd,
                                        &[TELNET_IAC, TELNET_WILL, TELOPT_ECHO],
                                    );
                                    let _ = sock_write_all(sys, fd, b"\r\nPassword: ");
                                } else {
                                    let _ = sock_write_all(sys, fd, b"\r\nlogin: ");
                                }
                            } else {
                                let uname = pending_user.take().unwrap_or_default();
                                let _ = sock_write_all(
                                    sys,
                                    fd,
                                    &[TELNET_IAC, TELNET_WONT, TELOPT_ECHO],
                                );
                                match crate::shadow::verify_user_password(sys, None, &uname, &line) {
                                    Ok((uid, gid, home, shell)) => {
                                        auth_ctx = Some((uname, uid, gid, home, shell));
                                        let _ = sock_write_all(sys, fd, b"\r\n$ ");
                                    }
                                    Err(()) => {
                                        failed_attempts += 1;
                                        let _ = sock_write_all(sys, fd, b"\r\nLogin incorrect.\r\n");
                                        if failed_attempts >= 3 {
                                            return;
                                        }
                                        let _ = sock_write_all(sys, fd, b"login: ");
                                    }
                                }
                            }
                        } else {
                            let cmd = line.trim_ascii();
                            if cmd == b"exit" || cmd == b"logout" {
                                let _ = sock_write_all(sys, fd, b"\r\nlogout\r\n");
                                return;
                            }
                            if !cmd.is_empty() {
                                if let Some((ref uname, uid, gid, ref home, ref shell)) = auth_ctx {
                                    let sh = if shell.is_empty() {
                                        b"/bin/sh".as_slice()
                                    } else {
                                        shell.as_slice()
                                    };
                                    let argv = [sh, b"-c".as_slice(), cmd];
                                    if let Ok((_, out, err)) = fork_exec_as_user_stdio(
                                        sys, uname, uid, gid, home, sh, sh, &argv, None,
                                    ) {
                                        let _ = sock_write_all(sys, fd, b"\r\n");
                                        let _ = sock_write_all(sys, fd, &encode_nvt_data(&unix_to_netascii(&out)));
                                        let _ = sock_write_all(sys, fd, &encode_nvt_data(&unix_to_netascii(&err)));
                                    } else {
                                        let _ = sock_write_all(sys, fd, b"\r\n");
                                    }
                                }
                            } else {
                                let _ = sock_write_all(sys, fd, b"\r\n");
                            }
                            let _ = sock_write_all(sys, fd, b"$ ");
                        }
                    } else {
                        line_buf.push(b);
                    }
                }
            }
            Err(e) if is_timeout_err(e) => continue,
            Err(_) => break,
        }
    }
}

fn applet_telnetd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    _pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut no_hostinfo = false;
    let mut exec_login: Option<Vec<u8>> = None;
    let mut daemon = false;
    let mut port: u16 = 23;

    for (k, v) in opts {
        match k.as_slice() {
            b"h" | b"no-hostinfo" => no_hostinfo = true,
            b"E" | b"exec-login" => exec_login = v.clone(),
            b"D" | b"daemon" => daemon = true,
            b"p" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_port_u16(val) {
                        port = p;
                        daemon = true;
                    }
                }
            }
            _ => {}
        }
    }

    if !daemon {
        telnetd_serve_conn(sys, 0, no_hostinfo, exec_login.as_deref());
        return 0;
    }

    let (lfd, _) = match tcp_listen_v4(sys, [0, 0, 0, 0], port, 16) {
        Ok(s) => s,
        Err(e) => return simple_err(sys, prog, b"cannot bind telnetd listener", e.max(1)),
    };
    loop {
        match sys.net_accept(lfd, 5000) {
            Ok((cfd, _, _)) => {
                telnetd_serve_conn(sys, cfd, no_hostinfo, exec_login.as_deref());
                let _ = sys.close_fd(cfd);
            }
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }
    let _ = sys.close_fd(lfd);
    0
}

// ============================================================================
// 8. syslogd & inetutils-logger
// ============================================================================

const SYSLOG_FACILITIES: &[(&[u8], usize)] = &[
    (b"kern", 0),
    (b"user", 1),
    (b"mail", 2),
    (b"daemon", 3),
    (b"auth", 4),
    (b"security", 4),
    (b"syslog", 5),
    (b"lpr", 6),
    (b"news", 7),
    (b"uucp", 8),
    (b"cron", 9),
    (b"authpriv", 10),
    (b"ftp", 11),
    (b"ntp", 12),
    (b"audit", 13),
    (b"alert", 14),
    (b"clock", 15),
    (b"local0", 16),
    (b"local1", 17),
    (b"local2", 18),
    (b"local3", 19),
    (b"local4", 20),
    (b"local5", 21),
    (b"local6", 22),
    (b"local7", 23),
];

const SYSLOG_SEVERITIES: &[(&[u8], usize)] = &[
    (b"emerg", 0),
    (b"panic", 0),
    (b"alert", 1),
    (b"crit", 2),
    (b"err", 3),
    (b"error", 3),
    (b"warning", 4),
    (b"warn", 4),
    (b"notice", 5),
    (b"info", 6),
    (b"debug", 7),
];

fn lookup_syslog_code(tok: &[u8], table: &[(&[u8], usize)]) -> Option<usize> {
    if let Some(n) = parse_pos_u64(tok) {
        return Some(n as usize);
    }
    table
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(tok))
        .map(|(_, val)| *val)
}

fn parse_syslog_pri_spec(spec: &[u8]) -> Option<usize> {
    if let Some(dot) = spec.iter().position(|&b| b == b'.') {
        let fac = lookup_syslog_code(&spec[..dot], SYSLOG_FACILITIES)?;
        let sev = lookup_syslog_code(&spec[dot + 1..], SYSLOG_SEVERITIES)?;
        Some(inet_syslog_pri(fac, sev))
    } else if let Some(sev) = lookup_syslog_code(spec, SYSLOG_SEVERITIES) {
        Some(inet_syslog_pri(1, sev))
    } else if let Some(n) = parse_pos_u64(spec) {
        Some(inet_syslog_pri((n as usize) >> 3, (n as usize) & 7))
    } else {
        None
    }
}

#[derive(Clone)]
enum SyslogDest {
    File { path: Vec<u8>, sync: bool },
    Remote { host: Vec<u8>, port: u16 },
}

#[derive(Clone)]
struct SyslogRule {
    // mask[facility] = bitmask of allowed severities 0..=7
    mask: [u8; 24],
    dest: SyslogDest,
}

fn parse_syslog_conf(data: &[u8]) -> Vec<SyslogRule> {
    let mut rules = Vec::new();
    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line
            .strip_suffix(b"\r")
            .unwrap_or(raw_line)
            .split(|&b| b == b'#')
            .next()
            .unwrap_or(b"")
            .trim_ascii();
        if line.is_empty() {
            continue;
        }
        let toks = split_ascii_ws(line);
        if toks.len() < 2 {
            continue;
        }
        let sel_str = toks[0];
        let dest_str = toks[1];

        let mut mask = [0u8; 24];
        for selector in sel_str.split(|&b| b == b';') {
            let Some(dot) = selector.iter().position(|&b| b == b'.') else {
                continue;
            };
            let fac_part = &selector[..dot];
            let mut pri_part = &selector[dot + 1..];
            let mut negate = false;
            let mut exact = false;
            if let Some(rest) = pri_part.strip_prefix(b"!") {
                negate = true;
                pri_part = rest;
            }
            if let Some(rest) = pri_part.strip_prefix(b"=") {
                exact = true;
                pri_part = rest;
            }
            let sev_mask: u8 = if pri_part == b"*" {
                0xFF
            } else if pri_part.eq_ignore_ascii_case(b"none") {
                0x00
            } else if let Some(sev) = lookup_syslog_code(pri_part, SYSLOG_SEVERITIES) {
                let s = sev.min(7);
                if exact {
                    1u8 << s
                } else {
                    let mut m = 0u8;
                    for lvl in 0..=s {
                        m |= 1u8 << lvl;
                    }
                    m
                }
            } else {
                continue;
            };

            let mut fac_indices = Vec::new();
            if fac_part == b"*" {
                for f in 0..24 {
                    fac_indices.push(f);
                }
            } else {
                for fname in fac_part.split(|&b| b == b',') {
                    if let Some(f) = lookup_syslog_code(fname, SYSLOG_FACILITIES) {
                        if f < 24 {
                            fac_indices.push(f);
                        }
                    }
                }
            }
            for f in fac_indices {
                if pri_part.eq_ignore_ascii_case(b"none") {
                    mask[f] = 0;
                } else if negate {
                    mask[f] &= !sev_mask;
                } else {
                    mask[f] |= sev_mask;
                }
            }
        }

        let dest = if let Some(host_spec) = dest_str.strip_prefix(b"@") {
            let (h, p) = parse_host_port(host_spec, 514).unwrap_or((host_spec.to_vec(), 514));
            SyslogDest::Remote { host: h, port: p }
        } else if let Some(path) = dest_str.strip_prefix(b"-") {
            SyslogDest::File {
                path: path.to_vec(),
                sync: false,
            }
        } else {
            SyslogDest::File {
                path: dest_str.to_vec(),
                sync: true,
            }
        };
        rules.push(SyslogRule { mask, dest });
    }
    rules
}

fn syslog_parse_packet(pkt: &[u8]) -> (usize, usize, &[u8]) {
    if pkt.starts_with(b"<") {
        if let Some(gt) = pkt[1..].iter().position(|&b| b == b'>') {
            if gt > 0 && gt <= 4 {
                if let Some(pri) = parse_pos_u64(&pkt[1..1 + gt]) {
                    let p = pri as usize;
                    let raw_fac = (p >> 3).min(23);
                    // N25: Remap user/network-supplied LOG_KERN (facility 0) to LOG_USER (facility 1).
                    let fac = if raw_fac == 0 { 1 } else { raw_fac };
                    let sev = p & 7;
                    return (fac, sev, &pkt[2 + gt..]);
                }
            }
        }
    }
    (1, 5, pkt)
}

fn syslog_sanitize_body(body: &[u8]) -> Vec<u8> {
    // N25: Prevent multiline/control log forgery (matches inetutils syslogd.c).
    let mut out = Vec::with_capacity(body.len());
    for &b in body {
        match b {
            0 => {}
            b'\r' | b'\n' => out.push(b' '),
            b'\t' => out.push(b'\t'),
            0x01..=0x1f => {
                out.push(b'^');
                out.push(b + 0x40);
            }
            0x7f => {
                out.push(b'^');
                out.push(b'?');
            }
            _ => out.push(b),
        }
    }
    out
}

fn applet_syslogd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    _pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut rcfile = b"/etc/syslog.conf".to_vec();
    let mut explicit_rcfile = false;
    let mut rcdir: Option<Vec<u8>> = None;
    let mut unix_socks = Vec::new();
    let mut primary_unix = b"/dev/log".to_vec();
    let mut no_unixaf = false;
    let mut inet_recv = false;
    let mut bind_addr: Option<Vec<u8>> = None;
    let mut bind_port: u16 = 514;
    let mut forward_remote = false;
    let mut no_forward = false;
    let mut force_sync = false;
    let mut mark_mins: u64 = 20;

    for (k, v) in opts {
        match k.as_slice() {
            b"f" | b"rcfile" => {
                if let Some(val) = v {
                    rcfile = val.clone();
                    explicit_rcfile = true;
                }
            }
            b"D" | b"rcdir" => rcdir = v.clone(),
            b"p" | b"socket" => {
                if let Some(val) = v {
                    primary_unix = val.clone();
                }
            }
            b"a" => {
                if let Some(val) = v {
                    unix_socks.push(val.clone());
                }
            }
            b"no-unixaf" => no_unixaf = true,
            b"r" | b"inet" => inet_recv = true,
            b"b" | b"bind" => bind_addr = v.clone(),
            b"B" | b"bind-port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_port_u16(val) {
                        bind_port = p;
                    }
                }
            }
            b"h" | b"hop" => forward_remote = true,
            b"no-forward" => no_forward = true,
            b"S" | b"sync" => force_sync = true,
            b"m" | b"mark" => {
                if let Some(val) = v {
                    mark_mins = parse_pos_u64(val).unwrap_or(20);
                }
            }
            _ => {}
        }
    }

    let mut rules = Vec::new();
    match sys.read_file(&rcfile) {
        Ok(conf_data) => {
            rules.extend(parse_syslog_conf(&conf_data));
        }
        Err(e) => {
            if explicit_rcfile {
                return simple_err(sys, prog, b"cannot read syslog configuration file", e.max(1));
            }
            let _ = simple_err(
                sys,
                prog,
                b"warning: cannot read default /etc/syslog.conf",
                1,
            );
        }
    }
    if let Some(ref dir) = rcdir {
        match sys.read_dir(dir) {
            Ok(entries) => {
                for (name, _) in entries {
                    if name.ends_with(b".conf") {
                        let p = path_join(dir, &name);
                        if let Ok(d) = sys.read_file(&p) {
                            rules.extend(parse_syslog_conf(&d));
                        }
                    }
                }
            }
            Err(e) => {
                return simple_err(sys, prog, b"cannot read syslog configuration directory", e.max(1));
            }
        }
    }
    if rules.is_empty() {
        // N26: Never silently turn into a black hole when no valid rules are configured;
        // install emergency *.err -> /dev/console fallback (matching inetutils syslogd.c).
        let _ = simple_err(
            sys,
            prog,
            b"warning: no valid logging rules configured; routing *.err to /dev/console",
            1,
        );
        rules.push(SyslogRule {
            mask: [0x0F; 24], // severities 0..=3 (emerg, alert, crit, err)
            dest: SyslogDest::File {
                path: b"/dev/console".to_vec(),
                sync: true,
            },
        });
    }

    let mut fds: Vec<(i32, bool)> = Vec::new();
    if !no_unixaf {
        let mut paths = vec![primary_unix];
        paths.extend(unix_socks);
        for sock_path in paths {
            let _ = sys.unlink(&sock_path);
            if let Ok(fd) = sys.net_socket(AF_UNIX, SOCK_DGRAM, 0) {
                if sys.net_bind_unix(fd, &sock_path).is_ok() {
                    fds.push((fd, false));
                } else {
                    let _ = sys.close_fd(fd);
                }
            }
        }
    }

    if inet_recv {
        let ip4 = bind_addr
            .as_deref()
            .and_then(parse_ipv4)
            .unwrap_or([0, 0, 0, 0]);
        match udp_bind_v4(sys, ip4, bind_port) {
            Ok((fd, _)) => fds.push((fd, true)),
            Err(e) => {
                if fds.is_empty() {
                    return simple_err(sys, prog, b"cannot bind syslog socket", e.max(1));
                }
            }
        }
    }

    if fds.is_empty() {
        return simple_err(sys, prog, b"no syslog sockets available", 1);
    }

    let host_fallback = sys
        .uname()
        .map(|u| u.nodename)
        .unwrap_or_else(|_| b"localhost".to_vec());
    let poll_ms = if mark_mins > 0 { 5000 } else { 5000 };
    let mut buf = [0u8; 4096];

    loop {
        let mut pfds: Vec<(i32, i16, i16)> = fds.iter().map(|&(fd, _)| (fd, POLLIN, 0)).collect();
        match sys.net_poll_fds(&mut pfds, poll_ms) {
            Ok(0) => continue,
            Ok(_) => {
                for (&(fd, is_inet), &(_, _, rev)) in fds.iter().zip(pfds.iter()) {
                    if (rev & POLLIN) == 0 {
                        continue;
                    }
                    let Ok((n, peer_bytes, _)) = sys.net_recvfrom(fd, &mut buf, 0, 100) else {
                        continue;
                    };
                    if n == 0 {
                        continue;
                    }
                    let msg = buf[..n].trim_ascii_end();
                    let (fac, sev, body) = syslog_parse_packet(msg);
                    let safe_body = syslog_sanitize_body(body);
                    // N25: Always attach trusted server timestamp and source host metadata.
                    let now_sec = sys.clock_realtime_sec().unwrap_or(0);
                    let mut line = Vec::with_capacity(safe_body.len() + 64);
                    line.extend_from_slice(&format_rfc3164_ts(now_sec));
                    line.push(b' ');
                    if is_inet && peer_bytes.len() >= 4 {
                        line.extend_from_slice(&format_ipv4([
                            peer_bytes[0],
                            peer_bytes[1],
                            peer_bytes[2],
                            peer_bytes[3],
                        ]));
                    } else {
                        line.extend_from_slice(&host_fallback);
                    }
                    line.push(b' ');
                    line.extend_from_slice(&safe_body);
                    line.push(b'\n');

                    let mut fwd_pkt = format!("<{}>", (fac << 3) | (sev & 7)).into_bytes();
                    fwd_pkt.extend_from_slice(&line[..line.len().saturating_sub(1)]);

                    for rule in &rules {
                        if fac < 24 && (rule.mask[fac] & (1u8 << sev.min(7))) != 0 {
                            match &rule.dest {
                                SyslogDest::File { path, sync } => {
                                    let _ = append_file_all(sys, path, &line, *sync || force_sync);
                                }
                                SyslogDest::Remote { host, port } => {
                                    if forward_remote && !no_forward && !is_inet {
                                        if let Ok(addrs) = resolve_host_addrs(sys, host, 0) {
                                            if let Some(&IpAddr::V4(v4)) = addrs.first() {
                                                if let Ok(ufd) = sys.net_socket(AF_INET, SOCK_DGRAM, 0) {
                                                    let _ = sys.net_sendto_v4(
                                                        ufd,
                                                        &fwd_pkt,
                                                        0,
                                                        SockAddrIn4 { ip: v4, port: *port },
                                                    );
                                                    let _ = sys.close_fd(ufd);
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
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }

    for (fd, _) in fds {
        let _ = sys.close_fd(fd);
    }
    0
}

fn applet_inetutils_logger(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut to_stderr = false;
    let mut tag: Option<Vec<u8>> = None;
    let mut pri = inet_syslog_pri(1, 5);
    let mut file_path: Option<Vec<u8>> = None;
    let mut unix_sock: Option<Vec<u8>> = None;
    let mut host_spec: Option<Vec<u8>> = None;
    let mut pid_opt: Option<Option<Vec<u8>>> = None;
    let mut family_pref = 0u8;
    let mut rfc5424 = false;

    for (k, v) in opts {
        match k.as_slice() {
            b"s" | b"stderr" => to_stderr = true,
            b"t" | b"tag" => tag = v.clone(),
            b"f" | b"file" => file_path = v.clone(),
            b"u" | b"unix" | b"socket" => unix_sock = v.clone(),
            b"h" | b"host" => host_spec = v.clone(),
            b"4" | b"ipv4" => family_pref = 4,
            b"6" | b"ipv6" => family_pref = 6,
            b"rfc5424" => rfc5424 = true,
            b"rfc3164" => rfc5424 = false,
            b"i" | b"id" => pid_opt = Some(v.clone()),
            b"p" | b"priority" => {
                if let Some(val) = v {
                    match parse_syslog_pri_spec(val) {
                        Some(p) => pri = p,
                        None => return simple_err(sys, prog, b"unknown priority name", 1),
                    }
                }
            }
            _ => {}
        }
    }

    let mut lines: Vec<Vec<u8>> = Vec::new();
    if !pos.is_empty() {
        let mut msg = Vec::new();
        for (idx, word) in pos.iter().enumerate() {
            if idx > 0 {
                msg.push(b' ');
            }
            msg.extend_from_slice(word);
        }
        lines.push(msg);
    } else if let Some(ref fpath) = file_path {
        let Ok(data) = sys.read_file(fpath) else {
            return simple_err(sys, prog, b"cannot read log file", 1);
        };
        for l in data.split(|&b| b == b'\n') {
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            if !l.is_empty() {
                lines.push(l.to_vec());
            }
        }
    } else {
        let data = read_stdin_all(sys);
        for l in data.split(|&b| b == b'\n') {
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            if !l.is_empty() {
                lines.push(l.to_vec());
            }
        }
    }

    if lines.is_empty() {
        return 0;
    }

    let eff_tag = tag.unwrap_or_else(|| b"logger".to_vec());
    let pid_suffix = match &pid_opt {
        Some(Some(custom)) => {
            let mut s = Vec::new();
            s.push(b'[');
            s.extend_from_slice(custom);
            s.push(b']');
            s
        }
        Some(None) => format!("[{}]", sys.getpid()).into_bytes(),
        None => Vec::new(),
    };
    let nodename = sys
        .uname()
        .map(|u| u.nodename)
        .unwrap_or_else(|_| b"localhost".to_vec());
    let now_sec = sys.clock_realtime_sec().unwrap_or(0);
    let ts3164 = format_rfc3164_ts(now_sec);
    let ts5424 = format_rfc5424_ts(now_sec);

    for msg_body in &lines {
        if to_stderr {
            let mut err_line = Vec::new();
            err_line.extend_from_slice(&eff_tag);
            err_line.extend_from_slice(&pid_suffix);
            err_line.extend_from_slice(b": ");
            err_line.extend_from_slice(msg_body);
            err_line.push(b'\n');
            write_stream(sys, true, &err_line);
        }

        let mut pkt = format!("<{pri}>").into_bytes();
        if rfc5424 {
            pkt.extend_from_slice(b"1 ");
            pkt.extend_from_slice(&ts5424);
            pkt.push(b' ');
            pkt.extend_from_slice(&nodename);
            pkt.push(b' ');
            pkt.extend_from_slice(&eff_tag);
            pkt.push(b' ');
            if let Some(ref pid_custom) = pid_opt {
                match pid_custom {
                    Some(c) => pkt.extend_from_slice(c),
                    None => pkt.extend_from_slice(format!("{}", sys.getpid()).as_bytes()),
                }
            } else {
                pkt.push(b'-');
            }
            pkt.extend_from_slice(b" - - ");
            pkt.extend_from_slice(msg_body);
        } else {
            pkt.extend_from_slice(&ts3164);
            pkt.push(b' ');
            if host_spec.is_some() {
                pkt.extend_from_slice(&nodename);
                pkt.push(b' ');
            }
            pkt.extend_from_slice(&eff_tag);
            pkt.extend_from_slice(&pid_suffix);
            pkt.extend_from_slice(b": ");
            pkt.extend_from_slice(msg_body);
        }

        if let Some(ref hspec) = host_spec {
            let Some((h, port)) = parse_host_port(hspec, 514) else {
                return simple_err(sys, prog, b"invalid host", 1);
            };
            let Ok(addrs) = resolve_host_addrs(sys, &h, family_pref) else {
                return simple_err(sys, prog, b"unknown host", 1);
            };
            if let Some(&ip) = addrs.first() {
                match ip {
                    IpAddr::V4(v4) => {
                        if let Ok(fd) = sys.net_socket(AF_INET, SOCK_DGRAM, 0) {
                            let _ = sys.net_sendto_v4(fd, &pkt, 0, SockAddrIn4 { ip: v4, port });
                            let _ = sys.close_fd(fd);
                        }
                    }
                    IpAddr::V6(v6) => {
                        if let Ok(fd) = sys.net_socket(AF_INET6, SOCK_DGRAM, 0) {
                            let _ = sys.net_sendto_v6(
                                fd,
                                &pkt,
                                0,
                                SockAddrIn6 {
                                    ip: v6,
                                    port,
                                    flowinfo: 0,
                                    scope_id: 0,
                                },
                            );
                            let _ = sys.close_fd(fd);
                        }
                    }
                }
            }
        } else {
            let sock_path = unix_sock.as_deref().unwrap_or(b"/dev/log");
            if let Ok(fd) = sys.unix_socket_connect(sock_path, 0) {
                let _ = sys.write_fd(fd, &pkt);
                let _ = sys.close_fd(fd);
            }
        }
    }
    0
}

// ============================================================================
// 9. inetd
// ============================================================================

struct InetdService {
    service: Vec<u8>,
    bind_ip: Option<IpAddr>,
    is_v6: bool,
    port: u16,
    is_tcp: bool,
    wait: bool,
    max_rate: u64,
    user_spec: Vec<u8>,
    server_prog: Vec<u8>,
    server_args: Vec<Vec<u8>>,
    fd: i32,
    wait_pid: Option<i32>,
    invocations_in_min: u64,
    window_start_sec: i64,
}

fn parse_inetd_conf(sys: &mut dyn Sys, data: &[u8], default_rate: u64) -> Vec<InetdService> {
    let mut services = Vec::new();
    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line
            .strip_suffix(b"\r")
            .unwrap_or(raw_line)
            .split(|&b| b == b'#')
            .next()
            .unwrap_or(b"")
            .trim_ascii();
        if line.is_empty() {
            continue;
        }
        let toks = split_ascii_ws(line);
        if toks.len() < 6 {
            continue;
        }
        let svc_raw = toks[0];
        let (host_opt, svc) = match svc_raw.iter().rposition(|&b| b == b':') {
            Some(pos) => {
                let mut h = &svc_raw[..pos];
                if h.starts_with(b"[") && h.ends_with(b"]") && h.len() >= 2 {
                    h = &h[1..h.len() - 1];
                }
                let host = if h.is_empty() || h == b"*" {
                    None
                } else {
                    Some(h)
                };
                (host, &svc_raw[pos + 1..])
            }
            None => (None, svc_raw),
        };
        let sock_type = toks[1];
        let proto = toks[2];
        let wait_tok = toks[3];
        let user_spec = toks[4];
        let server_prog = toks[5];
        let server_args: Vec<Vec<u8>> = toks[6..].iter().map(|s| s.to_vec()).collect();

        let is_tcp = sock_type == b"stream" || proto.starts_with(b"tcp");
        let Some(port) = resolve_service_port(sys, svc, if is_tcp { b"tcp" } else { b"udp" }) else {
            continue;
        };
        let bind_ip = host_opt.and_then(|h| {
            parse_ip_literal(h).or_else(|| resolve_host_addrs(sys, h, 0).ok().and_then(|v| v.into_iter().next()))
        });
        let is_v6 = proto.ends_with(b"6") || matches!(bind_ip, Some(IpAddr::V6(_)));
        let (wait_str, max_rate) = match wait_tok.iter().position(|&b| b == b'.') {
            Some(dot) => (
                &wait_tok[..dot],
                parse_pos_u64(&wait_tok[dot + 1..]).unwrap_or(default_rate),
            ),
            None => (wait_tok, default_rate),
        };
        services.push(InetdService {
            service: svc.to_vec(),
            bind_ip,
            is_v6,
            port,
            is_tcp,
            wait: wait_str == b"wait",
            max_rate,
            user_spec: user_spec.to_vec(),
            server_prog: server_prog.to_vec(),
            server_args,
            fd: -1,
            wait_pid: None,
            invocations_in_min: 0,
            window_start_sec: 0,
        });
    }
    services
}

fn inetd_handle_internal(sys: &mut dyn Sys, svc: &[u8], fd: i32, is_tcp: bool) {
    if is_tcp {
        match svc {
            b"echo" => {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock_read_with_timeout(sys, fd, &mut buf, 1000) {
                    if n == 0 || sock_write_all(sys, fd, &buf[..n]).is_err() {
                        break;
                    }
                }
            }
            b"discard" => {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock_read_with_timeout(sys, fd, &mut buf, 1000) {
                    if n == 0 {
                        break;
                    }
                }
            }
            b"daytime" => {
                let sec = sys.clock_realtime_sec().unwrap_or(0);
                let mut msg = format_rfc5424_ts(sec);
                msg.extend_from_slice(b"\r\n");
                let _ = sock_write_all(sys, fd, &msg);
            }
            b"time" => {
                let sec = (sys.clock_realtime_sec().unwrap_or(0) + 2_208_988_800) as u32;
                let _ = sock_write_all(sys, fd, &sec.to_be_bytes());
            }
            b"chargen" => {
                let line = b"!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefgh\r\n";
                let _ = sock_write_all(sys, fd, line);
            }
            _ => {}
        }
    } else {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer, port)) = sys.net_recvfrom(fd, &mut buf, 0, 200) {
            if peer.len() >= 4 {
                let ip = [peer[0], peer[1], peer[2], peer[3]];
                let addr = SockAddrIn4 { ip, port };
                match svc {
                    b"echo" => {
                        let _ = sys.net_sendto_v4(fd, &buf[..n], 0, addr);
                    }
                    b"daytime" => {
                        let sec = sys.clock_realtime_sec().unwrap_or(0);
                        let mut msg = format_rfc5424_ts(sec);
                        msg.extend_from_slice(b"\r\n");
                        let _ = sys.net_sendto_v4(fd, &msg, 0, addr);
                    }
                    b"time" => {
                        let sec = (sys.clock_realtime_sec().unwrap_or(0) + 2_208_988_800) as u32;
                        let _ = sys.net_sendto_v4(fd, &sec.to_be_bytes(), 0, addr);
                    }
                    _ => {}
                }
            }
        }
    }
}

fn udp_bind_v6(sys: &mut dyn Sys, ip: [u8; 16], port: u16) -> Result<(i32, u16), i32> {
    let fd = sys.net_socket(AF_INET6, SOCK_DGRAM, 0)?;
    let _ = sys.net_set_reuseaddr(fd, true);
    match sys.net_bind_v6(
        fd,
        SockAddrIn6 {
            ip,
            port,
            flowinfo: 0,
            scope_id: 0,
        },
    ) {
        Ok(p) => Ok((fd, p)),
        Err(e) => {
            let _ = sys.close_fd(fd);
            Err(e)
        }
    }
}

fn inetd_load_and_bind(
    sys: &mut dyn Sys,
    conf_paths: &[Vec<u8>],
    max_rate: u64,
) -> (Vec<InetdService>, Vec<(Vec<u8>, Vec<u8>)>) {
    let mut services = Vec::new();
    let mut snapshot = Vec::new();
    for cp in conf_paths {
        if let Ok(data) = sys.read_file(cp) {
            services.extend(parse_inetd_conf(sys, &data, max_rate));
            snapshot.push((cp.clone(), data));
        }
    }
    for svc in &mut services {
        if svc.is_v6 {
            let ip6 = match svc.bind_ip {
                Some(IpAddr::V6(v6)) => v6,
                _ => [0u8; 16],
            };
            if svc.is_tcp {
                if let Ok((fd, _)) = tcp_listen_v6(sys, ip6, svc.port, 16) {
                    svc.fd = fd;
                }
            } else if let Ok((fd, _)) = udp_bind_v6(sys, ip6, svc.port) {
                svc.fd = fd;
            }
        } else {
            let ip4 = match svc.bind_ip {
                Some(IpAddr::V4(v4)) => v4,
                _ => [0, 0, 0, 0],
            };
            if svc.is_tcp {
                if let Ok((fd, _)) = tcp_listen_v4(sys, ip4, svc.port, 16) {
                    svc.fd = fd;
                }
            } else if let Ok((fd, _)) = udp_bind_v4(sys, ip4, svc.port) {
                svc.fd = fd;
            }
        }
    }
    services.retain(|s| s.fd >= 0);
    (services, snapshot)
}

fn inetd_confs_changed(sys: &dyn Sys, conf_paths: &[Vec<u8>], snapshot: &[(Vec<u8>, Vec<u8>)]) -> bool {
    let mut cur = Vec::new();
    for cp in conf_paths {
        if let Ok(data) = sys.read_file(cp) {
            cur.push((cp.clone(), data));
        }
    }
    cur != snapshot
}

fn applet_inetd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut max_rate = 40u64;
    let mut foreground = false;
    let mut pidfile: Option<Vec<u8>> = None;
    for (k, v) in opts {
        match k.as_slice() {
            b"R" | b"rate" => {
                if let Some(val) = v {
                    if let Some(r) = parse_pos_u64(val) {
                        max_rate = r;
                    }
                }
            }
            b"d" | b"debug" | b"foreground" => foreground = true,
            b"p" | b"pidfile" => {
                pidfile = Some(
                    v.clone()
                        .unwrap_or_else(|| b"/var/run/inetd.pid".to_vec()),
                );
            }
            _ => {}
        }
    }

    let cwd = sys.getcwd().unwrap_or_else(|_| b"/".to_vec());
    let mut conf_paths = Vec::new();
    if pos.is_empty() {
        conf_paths.push(b"/etc/inetd.conf".to_vec());
    } else {
        for p in pos {
            let abs_p = normalize_lexical_path(&cwd, p);
            if let Ok(entries) = sys.read_dir(&abs_p) {
                for (name, _) in entries {
                    if !name.starts_with(b".") {
                        conf_paths.push(path_join(&abs_p, &name));
                    }
                }
            } else {
                conf_paths.push(abs_p);
            }
        }
    }

    if !foreground {
        let mut owned_args: Vec<Vec<u8>> = Vec::new();
        owned_args.push(b"inetd".to_vec());
        owned_args.push(b"--foreground".to_vec());
        if let Some(ref pf) = pidfile {
            let mut p_arg = b"-p".to_vec();
            p_arg.extend_from_slice(&normalize_lexical_path(&cwd, pf));
            owned_args.push(p_arg);
        }
        if max_rate != 40 {
            owned_args.push(format!("-R{max_rate}").into_bytes());
        }
        for cp in &conf_paths {
            owned_args.push(cp.clone());
        }
        let argv_refs: Vec<&[u8]> = owned_args.iter().map(|a| a.as_slice()).collect();
        if sys
            .setsid_exec(true, false, false, b"/proc/self/exe", &argv_refs)
            .is_ok()
        {
            return 0;
        }
    }

    sys.ignore_signal(1); // SIGHUP: reload configuration rather than terminate

    let (mut services, mut snapshot) = inetd_load_and_bind(sys, &conf_paths, max_rate);
    if services.is_empty() {
        return simple_err(sys, prog, b"could not bind any inetd service socket", 1);
    }

    if let Some(ref pf) = pidfile {
        let pid_str = format!("{}\n", sys.getpid());
        let _ = write_file_all(sys, pf, pid_str.as_bytes());
    }

    let mut nowait_pids: Vec<i32> = Vec::new();
    let mut drain_buf = [0u8; 2048];
    loop {
        // Reap finished wait-mode children non-blockingly so their service sockets resume polling
        // without blocking unrelated services (N20).
        for svc in &mut services {
            if let Some(wpid) = svc.wait_pid {
                match sys.wait_pid_status(wpid, true) {
                    Ok(Some(_)) | Err(10) => svc.wait_pid = None,
                    _ => {}
                }
            }
        }
        nowait_pids.retain(|&pid| !matches!(sys.wait_pid_status(pid, true), Ok(Some(_)) | Err(10)));

        if inetd_confs_changed(sys, &conf_paths, &snapshot) {
            let (new_svcs, new_snap) = inetd_load_and_bind(sys, &conf_paths, max_rate);
            if !new_svcs.is_empty() {
                for old in services {
                    let _ = sys.close_fd(old.fd);
                }
                services = new_svcs;
                snapshot = new_snap;
            } else {
                snapshot = new_snap;
            }
        }
        let mut active_indices: Vec<usize> = Vec::with_capacity(services.len());
        let mut pfds: Vec<(i32, i16, i16)> = Vec::with_capacity(services.len());
        for (idx, svc) in services.iter().enumerate() {
            if svc.wait_pid.is_none() {
                active_indices.push(idx);
                pfds.push((svc.fd, POLLIN, 0));
            }
        }
        if pfds.is_empty() {
            let mut empty: [(i32, i16, i16); 0] = [];
            let _ = sys.net_poll_fds(&mut empty, 50);
            continue;
        }
        match sys.net_poll_fds(&mut pfds, 200) {
            Ok(0) => continue,
            Ok(_) => {
                let now_sec = sys.clock_realtime_sec().unwrap_or(0);
                for (&svc_idx, &(_, _, rev)) in active_indices.iter().zip(pfds.iter()) {
                    if (rev & POLLIN) == 0 {
                        continue;
                    }
                    let svc = &mut services[svc_idx];
                    if now_sec - svc.window_start_sec >= 60 {
                        svc.window_start_sec = now_sec;
                        svc.invocations_in_min = 0;
                    }
                    if svc.max_rate > 0 && svc.invocations_in_min >= svc.max_rate {
                        // Drain pending trigger so rate-limited sockets do not hot-spin.
                        if svc.is_tcp {
                            if !svc.wait {
                                if let Ok((cfd, _, _)) = sys.net_accept(svc.fd, 0) {
                                    let _ = sys.close_fd(cfd);
                                }
                            }
                        } else {
                            let _ = sys.net_recvfrom(svc.fd, &mut drain_buf, 0, 0);
                        }
                        continue;
                    }
                    svc.invocations_in_min += 1;

                    if svc.is_tcp && svc.server_prog == b"internal" {
                        let Ok((cfd, _, _)) = sys.net_accept(svc.fd, 500) else {
                            continue;
                        };
                        inetd_handle_internal(sys, &svc.service, cfd, true);
                        let _ = sys.close_fd(cfd);
                    } else if !svc.is_tcp && svc.server_prog == b"internal" {
                        inetd_handle_internal(sys, &svc.service, svc.fd, false);
                    } else if svc.is_tcp && !svc.wait {
                        // TCP nowait: accept connection and hand connected fd to child.
                        let Ok((cfd, _, _)) = sys.net_accept(svc.fd, 500) else {
                            continue;
                        };
                        let Some((uname, uid, gid)) = inetd_parse_user_group(sys, &svc.user_spec) else {
                            let _ = sys.close_fd(cfd);
                            continue;
                        };
                        let mut argv_refs: Vec<&[u8]> =
                            svc.server_args.iter().map(|a| a.as_slice()).collect();
                        if argv_refs.is_empty() {
                            argv_refs.push(svc.server_prog.as_slice());
                        }
                        match sys.fork_process() {
                            Ok(0) => {
                                let _ = sys.close_fd(svc.fd);
                                if sys.dup2_fd(cfd, 0).is_err()
                                    || sys.dup2_fd(cfd, 1).is_err()
                                    || sys.dup2_fd(cfd, 2).is_err()
                                {
                                    let _ = sys.exit_process(126);
                                }
                                if cfd > 2 {
                                    let _ = sys.close_fd(cfd);
                                }
                                if drop_privileges_fail_closed(sys, &uname, uid, gid).is_err() {
                                    let _ = sys.exit_process(126);
                                }
                                let rc = sys.execvp(&svc.server_prog, &argv_refs);
                                let _ = sys.exit_process(if rc == 0 { 127 } else { rc });
                                return 127;
                            }
                            Ok(pid) => {
                                let _ = sys.close_fd(cfd);
                                nowait_pids.push(pid);
                            }
                            Err(_) => {
                                let _ = sys.close_fd(cfd);
                            }
                        }
                    } else {
                        // TCP wait OR UDP (wait/nowait): hand listening/datagram socket directly
                        // to child on fds 0..=2; drain pending UDP datagram on launch failure (N20).
                        let Some((uname, uid, gid)) = inetd_parse_user_group(sys, &svc.user_spec) else {
                            if !svc.is_tcp {
                                let _ = sys.net_recvfrom(svc.fd, &mut drain_buf, 0, 0);
                            }
                            continue;
                        };
                        let mut argv_refs: Vec<&[u8]> =
                            svc.server_args.iter().map(|a| a.as_slice()).collect();
                        if argv_refs.is_empty() {
                            argv_refs.push(svc.server_prog.as_slice());
                        }
                        match sys.fork_process() {
                            Ok(0) => {
                                if sys.dup2_fd(svc.fd, 0).is_err()
                                    || sys.dup2_fd(svc.fd, 1).is_err()
                                    || sys.dup2_fd(svc.fd, 2).is_err()
                                {
                                    let _ = sys.exit_process(126);
                                }
                                if svc.fd > 2 {
                                    let _ = sys.close_fd(svc.fd);
                                }
                                if drop_privileges_fail_closed(sys, &uname, uid, gid).is_err() {
                                    let _ = sys.exit_process(126);
                                }
                                let rc = sys.execvp(&svc.server_prog, &argv_refs);
                                let _ = sys.exit_process(if rc == 0 { 127 } else { rc });
                                return 127;
                            }
                            Ok(pid) => {
                                if svc.wait {
                                    svc.wait_pid = Some(pid);
                                } else {
                                    nowait_pids.push(pid);
                                }
                            }
                            Err(_) => {
                                if !svc.is_tcp {
                                    let _ = sys.net_recvfrom(svc.fd, &mut drain_buf, 0, 0);
                                }
                            }
                        }
                    }
                }
            }
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }

    for svc in services {
        let _ = sys.close_fd(svc.fd);
    }
    0
}

// ============================================================================
// 10. rexec, rexecd, rsh, rshd, rlogin, rlogind, rcp, talk, talkd, uucpd
// ============================================================================

fn relay_client_streams(sys: &mut dyn Sys, main_fd: i32, err_fd: Option<i32>, send_stdin: bool) {
    if send_stdin {
        let input = read_stdin_all(sys);
        if !input.is_empty() {
            let _ = sock_write_all(sys, main_fd, &input);
        }
        let _ = sys.net_shutdown(main_fd, SHUT_WR);
    }

    let mut main_open = true;
    let mut err_open = err_fd.is_some();
    let mut buf = [0u8; 4096];

    while main_open || err_open {
        let mut pfds = Vec::new();
        if main_open {
            pfds.push((main_fd, POLLIN, 0i16));
        }
        if err_open {
            if let Some(efd) = err_fd {
                pfds.push((efd, POLLIN, 0i16));
            }
        }
        if pfds.is_empty() {
            break;
        }
        match sys.net_poll_fds(&mut pfds, 5000) {
            Ok(_) => {
                let mut idx = 0usize;
                if main_open {
                    let rev = pfds[idx].2;
                    idx += 1;
                    if (rev & (POLLIN | POLLHUP | POLLERR)) != 0 {
                        match sys.read_fd(main_fd, &mut buf) {
                            Ok(0) | Err(_) => main_open = false,
                            Ok(n) => write_stream(sys, false, &buf[..n]),
                        }
                    }
                }
                if err_open {
                    if let Some(efd) = err_fd {
                        let rev = pfds[idx].2;
                        if (rev & (POLLIN | POLLHUP | POLLERR)) != 0 {
                            match sys.read_fd(efd, &mut buf) {
                                Ok(0) | Err(_) => err_open = false,
                                Ok(n) => write_stream(sys, true, &buf[..n]),
                            }
                        }
                    }
                }
            }
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }
    if let Some(efd) = err_fd {
        let _ = sys.close_fd(efd);
    }
}

fn applet_rexec(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut user: Option<Vec<u8>> = None;
    let mut pass: Option<Vec<u8>> = None;
    let mut host: Option<Vec<u8>> = None;
    let mut port: u16 = 512;
    let mut noerr = false;
    let mut err_port_opt: Option<u16> = None;
    let mut family_pref = 0u8;

    for (k, v) in opts {
        match k.as_slice() {
            b"u" | b"user" => user = v.clone(),
            b"p" | b"password" => pass = v.clone(),
            b"h" | b"host" => host = v.clone(),
            b"P" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_nz_port_u16(val) {
                        port = p;
                    }
                }
            }
            b"e" | b"error" => {
                if let Some(val) = v {
                    err_port_opt = parse_nz_port_u16(val);
                }
            }
            b"n" | b"noerr" => noerr = true,
            b"4" | b"ipv4" => family_pref = 4,
            b"6" | b"ipv6" => family_pref = 6,
            b"a" | b"ipany" => family_pref = 0,
            _ => {}
        }
    }

    let mut cmd_parts: Vec<Vec<u8>> = Vec::new();
    if host.is_some() {
        cmd_parts.extend_from_slice(pos);
    } else if user.is_some() || pass.is_some() {
        if let Some(h) = pos.first() {
            host = Some(h.clone());
            cmd_parts.extend_from_slice(&pos[1..]);
        }
    } else if pos.len() >= 4 {
        host = Some(pos[0].clone());
        user = Some(pos[1].clone());
        pass = Some(pos[2].clone());
        cmd_parts.extend_from_slice(&pos[3..]);
    } else if pos.len() >= 2 {
        host = Some(pos[0].clone());
        cmd_parts.extend_from_slice(&pos[1..]);
    }

    let mut err = Vec::new();
    if user.is_none() {
        err.extend_from_slice(prog);
        err.extend_from_slice(b": user not specified\n");
    }
    if pass.is_none() {
        err.extend_from_slice(prog);
        err.extend_from_slice(b": password not specified\n");
    }
    if host.is_none() {
        err.extend_from_slice(prog);
        err.extend_from_slice(b": host not specified\n");
    }
    if cmd_parts.is_empty() {
        err.extend_from_slice(prog);
        err.extend_from_slice(b": command not specified\n");
    }
    if !err.is_empty() {
        write_stream(sys, true, &err);
        return 1;
    }

    let host_b = host.unwrap_or_default();
    let user_b = user.unwrap_or_default();
    let pass_b = pass.unwrap_or_default();
    let mut cmd_b = Vec::new();
    for (idx, part) in cmd_parts.iter().enumerate() {
        if idx > 0 {
            cmd_b.push(b' ');
        }
        cmd_b.extend_from_slice(part);
    }

    let Ok((fd, peer_ip)) = tcp_connect_host(sys, &host_b, port, family_pref, 5000) else {
        return simple_err(sys, prog, b"connect failed", 1);
    };

    let (err_listener, stderr_port) = if noerr {
        (None, 0u16)
    } else {
        let bind_port = err_port_opt.unwrap_or(0);
        let listen_res = match peer_ip {
            IpAddr::V4(_) => tcp_listen_v4(sys, [0, 0, 0, 0], bind_port, 1),
            IpAddr::V6(_) => tcp_listen_v6(sys, [0; 16], bind_port, 1),
        };
        match listen_res {
            Ok((lfd, lport)) => (Some(lfd), lport),
            Err(_) => (None, 0u16),
        }
    };

    let mut hdr = format!("{stderr_port}").into_bytes();
    hdr.push(0);
    hdr.extend_from_slice(&user_b);
    hdr.push(0);
    hdr.extend_from_slice(&pass_b);
    hdr.push(0);
    hdr.extend_from_slice(&cmd_b);
    hdr.push(0);

    if sock_write_all(sys, fd, &hdr).is_err() {
        if let Some(lfd) = err_listener {
            let _ = sys.close_fd(lfd);
        }
        let _ = sys.close_fd(fd);
        return simple_err(sys, prog, b"write failed", 1);
    }

    let err_conn = if let Some(lfd) = err_listener {
        let res = sys.net_accept(lfd, 5000).ok().map(|(efd, _, _)| efd);
        let _ = sys.close_fd(lfd);
        res
    } else {
        None
    };

    let mut status_b = [0u8; 1];
    match sock_read_with_timeout(sys, fd, &mut status_b, 5000) {
        Ok(1) if status_b[0] == 0 => {}
        Ok(1) => {
            let mut msg = Vec::new();
            let mut tmp = [0u8; 512];
            while let Ok(n) = sock_read_with_timeout(sys, fd, &mut tmp, 1000) {
                if n == 0 {
                    break;
                }
                msg.extend_from_slice(&tmp[..n]);
                if msg.contains(&b'\n') {
                    break;
                }
            }
            write_stream(sys, true, &msg);
            if let Some(efd) = err_conn {
                let _ = sys.close_fd(efd);
            }
            let _ = sys.close_fd(fd);
            return 1;
        }
        _ => {
            if let Some(efd) = err_conn {
                let _ = sys.close_fd(efd);
            }
            let _ = sys.close_fd(fd);
            return simple_err(sys, prog, b"protocol error", 1);
        }
    }

    relay_client_streams(sys, fd, err_conn, true);
    let _ = sys.close_fd(fd);
    0
}

fn rexecd_serve_conn(sys: &mut dyn Sys, fd: i32, peer_ip: Option<&[u8]>) {
    let Ok(port_bytes) = sock_read_exact_nul(sys, fd, 16, 5000) else {
        return;
    };
    let Ok(user) = sock_read_exact_nul(sys, fd, 256, 5000) else {
        return;
    };
    let Ok(pass) = sock_read_exact_nul(sys, fd, 256, 5000) else {
        return;
    };
    let Ok(cmd) = sock_read_exact_nul(sys, fd, 4096, 5000) else {
        return;
    };

    let stderr_port = parse_port_u16(&port_bytes).unwrap_or(0);
    let mut err_fd: Option<i32> = None;
    if stderr_port > 0 {
        let ip4 = peer_ip
            .filter(|b| b.len() >= 4)
            .map(|b| [b[0], b[1], b[2], b[3]])
            .unwrap_or([127, 0, 0, 1]);
        if let Ok(efd) = sys.net_socket(AF_INET, SOCK_STREAM, 0) {
            if sys
                .net_connect_v4(efd, SockAddrIn4 { ip: ip4, port: stderr_port }, 5000)
                .is_ok()
            {
                err_fd = Some(efd);
            } else {
                let _ = sys.close_fd(efd);
            }
        }
    }

    if user.is_empty() || pass.is_empty() || cmd.is_empty() {
        let _ = sock_write_all(sys, fd, b"\x01Login incorrect.\n");
        if let Some(efd) = err_fd {
            let _ = sys.close_fd(efd);
        }
        return;
    }

    let Ok((uid, gid, home, shell)) = crate::shadow::verify_user_password(sys, None, &user, &pass)
    else {
        let _ = sock_write_all(sys, fd, b"\x01Login incorrect.\n");
        if let Some(efd) = err_fd {
            let _ = sys.close_fd(efd);
        }
        return;
    };

    if sock_write_all(sys, fd, &[0u8]).is_err() {
        if let Some(efd) = err_fd {
            let _ = sys.close_fd(efd);
        }
        return;
    }

    let mut stdin_data = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sock_read_with_timeout(sys, fd, &mut buf, 100) {
        if n == 0 {
            break;
        }
        stdin_data.extend_from_slice(&buf[..n]);
    }

    let sh = if shell.is_empty() { b"/bin/sh".as_slice() } else { shell.as_slice() };
    let argv = [sh, b"-c".as_slice(), cmd.as_slice()];
    match fork_exec_as_user_stdio(sys, &user, uid, gid, &home, sh, sh, &argv, Some(&stdin_data)) {
        Ok((_, out, err)) => {
            if !out.is_empty() {
                let _ = sock_write_all(sys, fd, &out);
            }
            if !err.is_empty() {
                if let Some(efd) = err_fd {
                    let _ = sock_write_all(sys, efd, &err);
                } else {
                    let _ = sock_write_all(sys, fd, &err);
                }
            }
        }
        Err(_) => {
            let msg = b"rexecd: exec failed\n";
            if let Some(efd) = err_fd {
                let _ = sock_write_all(sys, efd, msg);
            } else {
                let _ = sock_write_all(sys, fd, msg);
            }
        }
    }

    if let Some(efd) = err_fd {
        let _ = sys.close_fd(efd);
    }
}

fn applet_rexecd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    _pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut daemon = false;
    let mut port: u16 = 512;
    for (k, v) in opts {
        match k.as_slice() {
            b"D" | b"daemon" => daemon = true,
            b"p" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_port_u16(val) {
                        port = p;
                        daemon = true;
                    }
                }
            }
            _ => {}
        }
    }

    if !daemon {
        rexecd_serve_conn(sys, 0, None);
        return 0;
    }

    let (lfd, _) = match tcp_listen_v4(sys, [0, 0, 0, 0], port, 16) {
        Ok(s) => s,
        Err(e) => return simple_err(sys, prog, b"cannot bind rexecd listener", e.max(1)),
    };
    loop {
        match sys.net_accept(lfd, 5000) {
            Ok((cfd, peer, _)) => {
                rexecd_serve_conn(sys, cfd, Some(&peer));
                let _ = sys.close_fd(cfd);
            }
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }
    let _ = sys.close_fd(lfd);
    0
}

fn rsh_wire_exec(
    sys: &mut dyn Sys,
    host: &[u8],
    port: u16,
    locuser: &[u8],
    remuser: &[u8],
    cmd: &[u8],
    family_pref: u8,
    no_input: bool,
) -> Result<(i32, Option<i32>), Vec<u8>> {
    let (fd, peer_ip) = tcp_connect_host(sys, host, port, family_pref, 5000)
        .map_err(|_| b"connect failed".to_vec())?;
    let listen_res = match peer_ip {
        IpAddr::V4(_) => tcp_listen_v4(sys, [0, 0, 0, 0], 0, 1),
        IpAddr::V6(_) => tcp_listen_v6(sys, [0; 16], 0, 1),
    };
    let (err_lfd, err_port) = match listen_res {
        Ok((lfd, lp)) => (Some(lfd), lp),
        Err(_) => (None, 0),
    };

    let mut hdr = format!("{err_port}").into_bytes();
    hdr.push(0);
    hdr.extend_from_slice(locuser);
    hdr.push(0);
    hdr.extend_from_slice(remuser);
    hdr.push(0);
    hdr.extend_from_slice(cmd);
    hdr.push(0);
    if sock_write_all(sys, fd, &hdr).is_err() {
        if let Some(lfd) = err_lfd {
            let _ = sys.close_fd(lfd);
        }
        let _ = sys.close_fd(fd);
        return Err(b"write failed".to_vec());
    }

    let err_fd = if let Some(lfd) = err_lfd {
        let r = sys.net_accept(lfd, 5000).ok().map(|(efd, _, _)| efd);
        let _ = sys.close_fd(lfd);
        r
    } else {
        None
    };

    let mut ack = [0u8; 1];
    match sock_read_with_timeout(sys, fd, &mut ack, 5000) {
        Ok(1) if ack[0] == 0 => {
            let _ = no_input;
            Ok((fd, err_fd))
        }
        Ok(1) => {
            let mut msg = Vec::new();
            let mut tmp = [0u8; 512];
            while let Ok(n) = sock_read_with_timeout(sys, fd, &mut tmp, 1000) {
                if n == 0 {
                    break;
                }
                msg.extend_from_slice(&tmp[..n]);
                if msg.contains(&b'\n') {
                    break;
                }
            }
            if let Some(efd) = err_fd {
                let _ = sys.close_fd(efd);
            }
            let _ = sys.close_fd(fd);
            Err(msg)
        }
        _ => {
            if let Some(efd) = err_fd {
                let _ = sys.close_fd(efd);
            }
            let _ = sys.close_fd(fd);
            Err(b"protocol error".to_vec())
        }
    }
}

fn applet_rsh(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    if pos.is_empty() {
        return simple_err(sys, prog, b"host not specified", 1);
    }
    let mut remuser: Option<Vec<u8>> = None;
    let mut no_input = false;
    let mut family_pref = 0u8;
    for (k, v) in opts {
        match k.as_slice() {
            b"l" | b"user" => remuser = v.clone(),
            b"n" | b"no-input" => no_input = true,
            b"4" | b"ipv4" => family_pref = 4,
            b"6" | b"ipv6" => family_pref = 6,
            _ => {}
        }
    }

    let target = &pos[0];
    let (u_prefix, host) = match target.iter().position(|&b| b == b'@') {
        Some(idx) => (Some(&target[..idx]), &target[idx + 1..]),
        None => (None, target.as_slice()),
    };
    let locuser = sys.env_var(b"USER").unwrap_or_else(|| b"root".to_vec());
    let eff_remuser = remuser
        .or_else(|| u_prefix.map(|x| x.to_vec()))
        .unwrap_or_else(|| locuser.clone());

    if pos.len() < 2 {
        return rlogin_connect(sys, prog, host, 513, &locuser, &eff_remuser, family_pref, Some(b'~'));
    }

    let mut cmd = Vec::new();
    for (idx, p) in pos[1..].iter().enumerate() {
        if idx > 0 {
            cmd.push(b' ');
        }
        cmd.extend_from_slice(p);
    }

    match rsh_wire_exec(sys, host, 514, &locuser, &eff_remuser, &cmd, family_pref, no_input) {
        Ok((fd, err_fd)) => {
            relay_client_streams(sys, fd, err_fd, !no_input);
            let _ = sys.close_fd(fd);
            0
        }
        Err(msg) => {
            write_stream(sys, true, &msg);
            if !msg.ends_with(b"\n") {
                write_stream(sys, true, b"\n");
            }
            1
        }
    }
}

fn rhosts_match_file(
    raw: &[u8],
    peer_candidates: &[Vec<u8>],
    locuser: &[u8],
    remuser: &[u8],
) -> bool {
    for raw_line in raw.split(|&b| b == b'\n') {
        let line = raw_line
            .strip_suffix(b"\r")
            .unwrap_or(raw_line)
            .split(|&b| b == b'#')
            .next()
            .unwrap_or(b"")
            .trim_ascii();
        if line.is_empty() {
            continue;
        }
        let toks = split_ascii_ws(line);
        if toks.is_empty() {
            continue;
        }
        let host_tok = toks[0];
        let user_tok = toks.get(1).copied();
        if host_tok.starts_with(b"-") {
            let deny_host = &host_tok[1..];
            if peer_candidates.iter().any(|c| c.as_slice() == deny_host) {
                if user_tok.is_none() || user_tok == Some(locuser) {
                    return false;
                }
            }
            continue;
        }
        if host_tok == b"+" {
            continue;
        }
        if !peer_candidates.iter().any(|c| c.as_slice() == host_tok) {
            continue;
        }
        match user_tok {
            Some(u) if u.starts_with(b"-") => {
                if &u[1..] == locuser {
                    return false;
                }
            }
            Some(u) if u == locuser => return true,
            Some(_) => {}
            None => {
                if locuser == remuser {
                    return true;
                }
            }
        }
    }
    false
}

fn verify_rhosts_auth(
    sys: &dyn Sys,
    peer_ip: Option<&[u8]>,
    peer_port: Option<u16>,
    locuser: &[u8],
    remuser: &[u8],
    no_rhosts: bool,
) -> Result<(u32, u32, Vec<u8>, Vec<u8>), ()> {
    if locuser.is_empty() || remuser.is_empty() {
        return Err(());
    }
    if sys.geteuid() == 0 {
        match peer_port {
            Some(p) if p > 0 && p < 1024 => {}
            _ => return Err(()),
        }
    }
    let (uid, gid, home, shell) = daemon_lookup_passwd_user(sys, remuser).ok_or(())?;
    let mut peer_candidates: Vec<Vec<u8>> = Vec::new();
    if let Some(ip) = peer_ip {
        if ip.len() == 4 {
            let v4 = [ip[0], ip[1], ip[2], ip[3]];
            peer_candidates.push(format_ipv4(v4));
            if let Ok(hosts_raw) = sys.read_file(b"/etc/hosts") {
                for line in hosts_raw.split(|&b| b == b'\n') {
                    let clean = line.split(|&b| b == b'#').next().unwrap_or(b"").trim_ascii();
                    let toks = split_ascii_ws(clean);
                    if toks.len() >= 2 && parse_ipv4(toks[0]) == Some(v4) {
                        for &name in &toks[1..] {
                            peer_candidates.push(name.to_vec());
                        }
                    }
                }
            }
        } else if ip.len() == 16 {
            let mut v6 = [0u8; 16];
            v6.copy_from_slice(ip);
            peer_candidates.push(format_ipv6(v6));
        }
    }
    if peer_candidates.is_empty() {
        return Err(());
    }

    if uid != 0 {
        if let Ok(heq) = sys.read_file(b"/etc/hosts.equiv") {
            if rhosts_match_file(&heq, &peer_candidates, locuser, remuser) {
                return Ok((uid, gid, home, shell));
            }
        }
    }

    if !no_rhosts && !home.is_empty() {
        let rhosts = path_join(&home, b".rhosts");
        if let Ok(st) = sys.stat(&rhosts, false) {
            let is_reg = (st.mode & 0o170000) == 0o100000;
            let owner_ok = st.uid == uid || st.uid == 0;
            let mode_ok = (st.mode & 0o022) == 0;
            if is_reg && owner_ok && mode_ok {
                if let Ok(rh_data) = sys.read_file(&rhosts) {
                    if rhosts_match_file(&rh_data, &peer_candidates, locuser, remuser) {
                        return Ok((uid, gid, home, shell));
                    }
                }
            }
        }
    }

    Err(())
}

fn rshd_serve_conn(
    sys: &mut dyn Sys,
    fd: i32,
    peer_ip: Option<&[u8]>,
    peer_port: Option<u16>,
    no_rhosts: bool,
) {
    let Ok(port_bytes) = sock_read_exact_nul(sys, fd, 16, 5000) else {
        return;
    };
    let Ok(locuser) = sock_read_exact_nul(sys, fd, 256, 5000) else {
        return;
    };
    let Ok(remuser) = sock_read_exact_nul(sys, fd, 256, 5000) else {
        return;
    };
    let Ok(cmd) = sock_read_exact_nul(sys, fd, 4096, 5000) else {
        return;
    };

    let err_port = parse_port_u16(&port_bytes).unwrap_or(0);
    let mut err_fd: Option<i32> = None;
    if err_port > 0 {
        let ip4 = peer_ip
            .filter(|b| b.len() >= 4)
            .map(|b| [b[0], b[1], b[2], b[3]])
            .unwrap_or([127, 0, 0, 1]);
        if let Ok(efd) = sys.net_socket(AF_INET, SOCK_STREAM, 0) {
            if sys
                .net_connect_v4(efd, SockAddrIn4 { ip: ip4, port: err_port }, 5000)
                .is_ok()
            {
                err_fd = Some(efd);
            } else {
                let _ = sys.close_fd(efd);
            }
        }
    }

    if remuser.is_empty() || locuser.is_empty() || cmd.is_empty() {
        let _ = sock_write_all(sys, fd, b"\x01Permission denied.\n");
        if let Some(efd) = err_fd {
            let _ = sys.close_fd(efd);
        }
        return;
    }
    let Ok((uid, gid, home, shell)) =
        verify_rhosts_auth(sys, peer_ip, peer_port, &locuser, &remuser, no_rhosts)
    else {
        let _ = sock_write_all(sys, fd, b"\x01Permission denied.\n");
        if let Some(efd) = err_fd {
            let _ = sys.close_fd(efd);
        }
        return;
    };
    if sock_write_all(sys, fd, &[0u8]).is_err() {
        if let Some(efd) = err_fd {
            let _ = sys.close_fd(efd);
        }
        return;
    }

    let mut stdin_data = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sock_read_with_timeout(sys, fd, &mut buf, 100) {
        if n == 0 {
            break;
        }
        stdin_data.extend_from_slice(&buf[..n]);
    }

    let sh = if shell.is_empty() { b"/bin/sh".as_slice() } else { shell.as_slice() };
    let argv = [sh, b"-c".as_slice(), cmd.as_slice()];
    match fork_exec_as_user_stdio(sys, &remuser, uid, gid, &home, sh, sh, &argv, Some(&stdin_data)) {
        Ok((_, out, err)) => {
            if !out.is_empty() {
                let _ = sock_write_all(sys, fd, &out);
            }
            if !err.is_empty() {
                if let Some(efd) = err_fd {
                    let _ = sock_write_all(sys, efd, &err);
                } else {
                    let _ = sock_write_all(sys, fd, &err);
                }
            }
        }
        Err(_) => {
            let _ = sock_write_all(sys, fd, b"rshd: exec failed\n");
        }
    }
    if let Some(efd) = err_fd {
        let _ = sys.close_fd(efd);
    }
}

fn applet_rshd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    _pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let no_rhosts = opts.iter().any(|(k, _)| matches!(k.as_slice(), b"l" | b"no-rhosts"));
    let mut port_opt: Option<u16> = None;
    for (k, v) in opts {
        if matches!(k.as_slice(), b"p" | b"port") {
            if let Some(val) = v {
                port_opt = parse_port_u16(val);
            }
        }
    }
    if let Some(port) = port_opt {
        let (lfd, _) = match tcp_listen_v4(sys, [0, 0, 0, 0], port, 16) {
            Ok(s) => s,
            Err(e) => return simple_err(sys, prog, b"cannot bind rshd listener", e.max(1)),
        };
        loop {
            match sys.net_accept(lfd, 5000) {
                Ok((cfd, peer, pport)) => {
                    rshd_serve_conn(sys, cfd, Some(&peer), Some(pport), no_rhosts);
                    let _ = sys.close_fd(cfd);
                }
                Err(e) if is_timeout_err(e) || e == 4 => continue,
                Err(_) => break,
            }
        }
        let _ = sys.close_fd(lfd);
        return 0;
    }
    rshd_serve_conn(sys, 0, None, None, no_rhosts);
    0
}

fn rlogin_connect(
    sys: &mut dyn Sys,
    prog: &[u8],
    host: &[u8],
    port: u16,
    locuser: &[u8],
    remuser: &[u8],
    family_pref: u8,
    esc_char: Option<u8>,
) -> i32 {
    let Ok((fd, _)) = tcp_connect_host(sys, host, port, family_pref, 5000) else {
        return simple_err(sys, prog, b"connect failed", 1);
    };
    let term = sys.env_var(b"TERM").unwrap_or_else(|| b"xterm".to_vec());
    let mut hs = Vec::new();
    hs.push(0);
    hs.extend_from_slice(locuser);
    hs.push(0);
    hs.extend_from_slice(remuser);
    hs.push(0);
    hs.extend_from_slice(&term);
    hs.extend_from_slice(b"/38400\0");
    if sock_write_all(sys, fd, &hs).is_err() {
        let _ = sys.close_fd(fd);
        return 1;
    }
    let mut ack = [0u8; 1];
    if sock_read_with_timeout(sys, fd, &mut ack, 5000).is_err() {
        let _ = sys.close_fd(fd);
        return 1;
    }
    let mut sbuf = [0u8; 4096];
    let mut ibuf = [0u8; 4096];
    let mut stdin_eof = false;
    loop {
        let mut pfds = Vec::new();
        pfds.push((fd, POLLIN, 0i16));
        if !stdin_eof {
            pfds.push((0, POLLIN, 0i16));
        }
        match sys.net_poll_fds(&mut pfds, 200) {
            Ok(_) => {
                if (pfds[0].2 & (POLLIN | POLLHUP | POLLERR)) != 0 {
                    match sys.read_fd(fd, &mut sbuf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => write_stream(sys, false, &sbuf[..n]),
                    }
                }
                if !stdin_eof && pfds.len() > 1 && (pfds[1].2 & (POLLIN | POLLHUP)) != 0 {
                    match sys.read_stdin(&mut ibuf) {
                        Ok(0) => stdin_eof = true,
                        Ok(n) => {
                            if let Some(ec) = esc_char {
                                if ibuf[..n].windows(2).any(|w| w == [ec, b'.']) {
                                    break;
                                }
                            }
                            if sock_write_all(sys, fd, &ibuf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => stdin_eof = true,
                    }
                }
            }
            Err(_) => {
                if !stdin_eof {
                    match sys.read_stdin(&mut ibuf) {
                        Ok(0) => stdin_eof = true,
                        Ok(n) => {
                            let _ = sock_write_all(sys, fd, &ibuf[..n]);
                        }
                        Err(_) => stdin_eof = true,
                    }
                }
                match sock_read_with_timeout(sys, fd, &mut sbuf, 200) {
                    Ok(0) => break,
                    Ok(n) => write_stream(sys, false, &sbuf[..n]),
                    Err(e) if is_timeout_err(e) && stdin_eof => break,
                    Err(e) if is_timeout_err(e) => {}
                    Err(_) => break,
                }
            }
        }
    }
    let _ = sys.close_fd(fd);
    0
}

fn applet_rlogin(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    if pos.is_empty() {
        return argp_err(sys, prog, b"missing host operand");
    }
    let mut remuser: Option<Vec<u8>> = None;
    let mut esc: Option<u8> = Some(b'~');
    let mut family_pref = 0u8;
    for (k, v) in opts {
        match k.as_slice() {
            b"l" | b"user" => remuser = v.clone(),
            b"e" | b"escape" => {
                if let Some(val) = v {
                    esc = Some(parse_escape_byte(val));
                }
            }
            b"E" | b"no-escape" => esc = None,
            b"4" | b"ipv4" => family_pref = 4,
            b"6" | b"ipv6" => family_pref = 6,
            _ => {}
        }
    }
    let target = &pos[0];
    let (u_prefix, host) = match target.iter().position(|&b| b == b'@') {
        Some(idx) => (Some(&target[..idx]), &target[idx + 1..]),
        None => (None, target.as_slice()),
    };
    let locuser = sys.env_var(b"USER").unwrap_or_else(|| b"root".to_vec());
    let eff_rem = remuser
        .or_else(|| u_prefix.map(|x| x.to_vec()))
        .unwrap_or_else(|| locuser.clone());
    rlogin_connect(sys, prog, host, 513, &locuser, &eff_rem, family_pref, esc)
}

fn rlogind_serve_conn(
    sys: &mut dyn Sys,
    fd: i32,
    peer_ip: Option<&[u8]>,
    peer_port: Option<u16>,
    no_rhosts: bool,
) {
    let Ok(_) = sock_read_exact_nul(sys, fd, 64, 5000) else {
        return;
    };
    let Ok(locuser) = sock_read_exact_nul(sys, fd, 256, 5000) else {
        return;
    };
    let Ok(remuser) = sock_read_exact_nul(sys, fd, 256, 5000) else {
        return;
    };
    let Ok(_term) = sock_read_exact_nul(sys, fd, 256, 5000) else {
        return;
    };
    let Ok((uid, gid, home, shell)) =
        verify_rhosts_auth(sys, peer_ip, peer_port, &locuser, &remuser, no_rhosts)
    else {
        let _ = sock_write_all(sys, fd, b"\x01Permission denied.\n");
        return;
    };
    if sock_write_all(sys, fd, &[0u8]).is_err() {
        return;
    }
    let sh = if shell.is_empty() { b"/bin/sh".as_slice() } else { shell.as_slice() };
    let mut reader = LineSockReader::new(fd);
    let _ = sock_write_all(sys, fd, b"$ ");
    while let Ok(Some(line)) = reader.read_line(sys, 10000) {
        let cmd = line.trim_ascii();
        if cmd == b"exit" || cmd == b"logout" {
            break;
        }
        if !cmd.is_empty() {
            let argv = [sh, b"-c".as_slice(), cmd];
            if let Ok((_, out, err)) =
                fork_exec_as_user_stdio(sys, &remuser, uid, gid, &home, sh, sh, &argv, None)
            {
                let _ = sock_write_all(sys, fd, &out);
                let _ = sock_write_all(sys, fd, &err);
            }
        }
        let _ = sock_write_all(sys, fd, b"$ ");
    }
}

fn applet_rlogind(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    _pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut daemon = false;
    let mut port = 513u16;
    let no_rhosts = opts.iter().any(|(k, _)| matches!(k.as_slice(), b"l" | b"no-rhosts"));
    for (k, v) in opts {
        match k.as_slice() {
            b"d" | b"daemon" => daemon = true,
            b"p" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_port_u16(val) {
                        port = p;
                        daemon = true;
                    }
                }
            }
            _ => {}
        }
    }
    if !daemon {
        rlogind_serve_conn(sys, 0, None, None, no_rhosts);
        return 0;
    }
    let (lfd, _) = match tcp_listen_v4(sys, [0, 0, 0, 0], port, 16) {
        Ok(s) => s,
        Err(e) => return simple_err(sys, prog, b"cannot bind rlogind listener", e.max(1)),
    };
    loop {
        match sys.net_accept(lfd, 5000) {
            Ok((cfd, peer, pport)) => {
                rlogind_serve_conn(sys, cfd, Some(&peer), Some(pport), no_rhosts);
                let _ = sys.close_fd(cfd);
            }
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }
    let _ = sys.close_fd(lfd);
    0
}

// ============================================================================
// rcp (C0644 size name\n protocol + local copy)
// ============================================================================

fn rcp_send_file(
    sys: &mut dyn Sys,
    out_fd: Option<i32>,
    in_fd: Option<i32>,
    path: &[u8],
    preserve: bool,
) -> Result<(), i32> {
    let st = sys.stat(path, true)?;
    let data = sys.read_file(path)?;
    let bname = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let write_out = |sys: &mut dyn Sys, bytes: &[u8]| -> Result<(), i32> {
        match out_fd {
            Some(fd) => sock_write_all(sys, fd, bytes),
            None => sys.write_stdout(bytes),
        }
    };
    let read_ack = |sys: &mut dyn Sys| -> Result<(), i32> {
        let mut b = [0u8; 1];
        let n = match in_fd {
            Some(fd) => sock_read_with_timeout(sys, fd, &mut b, 5000)?,
            None => sys.read_stdin(&mut b)?,
        };
        if n == 1 && b[0] == 0 {
            Ok(())
        } else {
            Err(5)
        }
    };

    if preserve {
        let thdr = format!("T{} 0 {} 0\n", st.mtime_sec.max(0), st.atime_sec.max(0));
        write_out(sys, thdr.as_bytes())?;
        read_ack(sys)?;
    }
    let mode = st.mode & 0o7777;
    let chdr = format!(
        "C{mode:04o} {} {}\n",
        data.len(),
        String::from_utf8_lossy(bname)
    );
    write_out(sys, chdr.as_bytes())?;
    read_ack(sys)?;
    write_out(sys, &data)?;
    write_out(sys, &[0u8])?;
    read_ack(sys)?;
    Ok(())
}

fn rcp_send_tree_inner(
    sys: &mut dyn Sys,
    out_fd: Option<i32>,
    in_fd: Option<i32>,
    path: &[u8],
    recursive: bool,
    preserve: bool,
    visited: &mut alloc::collections::BTreeSet<(u64, u64)>,
    depth: usize,
) -> Result<(), i32> {
    if depth > 512 {
        return Err(40);
    }
    let st = sys.stat(path, true)?;
    if (st.mode & 0o170000) == 0o040000 {
        if !recursive {
            return Err(21);
        }
        let key = (st.dev, st.ino);
        if st.ino != 0 && !visited.insert(key) {
            return Err(40);
        }
        let bname = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        let dhdr = format!("D{:04o} 0 {}\n", st.mode & 0o7777, String::from_utf8_lossy(bname));
        match out_fd {
            Some(fd) => sock_write_all(sys, fd, dhdr.as_bytes())?,
            None => sys.write_stdout(dhdr.as_bytes())?,
        }
        let mut ack = [0u8; 1];
        let n = match in_fd {
            Some(fd) => sock_read_with_timeout(sys, fd, &mut ack, 5000)?,
            None => sys.read_stdin(&mut ack)?,
        };
        if n != 1 || ack[0] != 0 {
            if st.ino != 0 {
                visited.remove(&key);
            }
            return Err(5);
        }
        let entries = sys.read_dir(path)?;
        for (name, _) in entries {
            if name == b"." || name == b".." {
                continue;
            }
            let child = path_join(path, &name);
            let r = rcp_send_tree_inner(
                sys,
                out_fd,
                in_fd,
                &child,
                recursive,
                preserve,
                visited,
                depth + 1,
            );
            if r.is_err() {
                if st.ino != 0 {
                    visited.remove(&key);
                }
                return r;
            }
        }
        if st.ino != 0 {
            visited.remove(&key);
        }
        match out_fd {
            Some(fd) => sock_write_all(sys, fd, b"E\n")?,
            None => sys.write_stdout(b"E\n")?,
        }
        let n2 = match in_fd {
            Some(fd) => sock_read_with_timeout(sys, fd, &mut ack, 5000)?,
            None => sys.read_stdin(&mut ack)?,
        };
        if n2 != 1 || ack[0] != 0 {
            return Err(5);
        }
        Ok(())
    } else {
        rcp_send_file(sys, out_fd, in_fd, path, preserve)
    }
}

fn rcp_send_tree(
    sys: &mut dyn Sys,
    out_fd: Option<i32>,
    in_fd: Option<i32>,
    path: &[u8],
    recursive: bool,
    preserve: bool,
) -> Result<(), i32> {
    let mut visited = alloc::collections::BTreeSet::new();
    rcp_send_tree_inner(sys, out_fd, in_fd, path, recursive, preserve, &mut visited, 0)
}

fn parse_rcp_header_fields(rest: &[u8]) -> Option<(u32, u64, &[u8])> {
    let sp1 = rest.iter().position(|&b| b == b' ')?;
    let mode_bytes = &rest[..sp1];
    let after1 = &rest[sp1 + 1..];
    let sp2 = after1.iter().position(|&b| b == b' ')?;
    let size_bytes = &after1[..sp2];
    let fname = &after1[sp2 + 1..];
    let mode_str = core::str::from_utf8(mode_bytes).ok()?;
    let mode = u32::from_str_radix(mode_str, 8).ok()?;
    let size = parse_pos_u64(size_bytes)?;
    Some((mode, size, fname))
}

fn rcp_valid_entry_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name != b"."
        && name != b".."
        && !name.iter().any(|&b| b == b'/' || b == 0)
}

fn rcp_recv_sink(
    sys: &mut dyn Sys,
    in_fd: Option<i32>,
    out_fd: Option<i32>,
    target: &[u8],
    is_dir_target: bool,
    preserve: bool,
) -> Result<(), i32> {
    let read_byte = |sys: &mut dyn Sys| -> Result<Option<u8>, i32> {
        let mut b = [0u8; 1];
        let n = match in_fd {
            Some(fd) => sock_read_with_timeout(sys, fd, &mut b, 5000)?,
            None => sys.read_stdin(&mut b)?,
        };
        if n == 0 { Ok(None) } else { Ok(Some(b[0])) }
    };
    let read_chunk = |sys: &mut dyn Sys, dst: &mut [u8]| -> Result<usize, i32> {
        match in_fd {
            Some(fd) => sock_read_with_timeout(sys, fd, dst, 5000),
            None => sys.read_stdin(dst),
        }
    };
    let read_line = |sys: &mut dyn Sys| -> Result<Option<Vec<u8>>, i32> {
        let mut line = Vec::new();
        loop {
            if line.len() > 8192 {
                return Err(22);
            }
            match read_byte(sys)? {
                None => return Ok(if line.is_empty() { None } else { Some(line) }),
                Some(b'\n') => return Ok(Some(line)),
                Some(c) => line.push(c),
            }
        }
    };
    let send_ack = |sys: &mut dyn Sys| -> Result<(), i32> {
        match out_fd {
            Some(fd) => sock_write_all(sys, fd, &[0u8]),
            None => sys.write_stdout(&[0u8]),
        }
    };

    let mut dir_stack = vec![target.to_vec()];
    let mut dir_is_container = vec![is_dir_target];
    send_ack(sys)?;

    let mut pending_mtime: Option<(i64, i64)> = None;
    while let Some(line) = read_line(sys)? {
        if line.is_empty() {
            continue;
        }
        match line[0] {
            b'T' => {
                let toks = split_ascii_ws(&line[1..]);
                if toks.len() >= 3 {
                    let mtime = parse_pos_u64(toks[0]).unwrap_or(0) as i64;
                    let atime = parse_pos_u64(toks[2]).unwrap_or(0) as i64;
                    pending_mtime = Some((atime, mtime));
                }
                send_ack(sys)?;
            }
            b'E' => {
                if dir_stack.len() > 1 {
                    dir_stack.pop();
                    dir_is_container.pop();
                }
                send_ack(sys)?;
            }
            b'D' | b'C' => {
                let is_dir = line[0] == b'D';
                let Some((mode, size, fname)) = parse_rcp_header_fields(&line[1..]) else {
                    return Err(22);
                };
                if !rcp_valid_entry_name(fname) {
                    return Err(1);
                }
                let safe_mode = mode & 0o0777;
                let cur_dir = dir_stack.last().unwrap();
                let cur_is_cont = *dir_is_container.last().unwrap();
                let dest_path = if cur_is_cont {
                    path_join(cur_dir, fname)
                } else {
                    cur_dir.clone()
                };
                if is_dir {
                    if let Err(e) = sys.mkdir(&dest_path, safe_mode) {
                        if e != 17 {
                            return Err(e);
                        }
                        if sys.lstat_kind(&dest_path) == Ok(rustbox_sys::FileKind::Symlink) {
                            return Err(40);
                        }
                    }
                    dir_stack.push(dest_path);
                    dir_is_container.push(true);
                    send_ack(sys)?;
                } else {
                    let out_file_fd = match sys.open_create_at_nofollow(
                        rustbox_sys::AT_FDCWD,
                        &dest_path,
                        0o600,
                        true,
                        false,
                    ) {
                        Ok(fd) => fd,
                        Err(38) => {
                            if sys.lstat_kind(&dest_path) == Ok(rustbox_sys::FileKind::Symlink) {
                                return Err(40);
                            }
                            sys.open_create_mode(&dest_path, 0o600, true, false)?
                        }
                        Err(e) => return Err(e),
                    };
                    send_ack(sys)?;
                    let mut remaining = size;
                    let mut chunk = [0u8; 16384];
                    while remaining > 0 {
                        let want = remaining.min(chunk.len() as u64) as usize;
                        let n = match read_chunk(sys, &mut chunk[..want]) {
                            Ok(0) => {
                                let _ = sys.close_fd(out_file_fd);
                                return Err(5);
                            }
                            Ok(n) => n,
                            Err(e) => {
                                let _ = sys.close_fd(out_file_fd);
                                return Err(e);
                            }
                        };
                        if let Err(e) = sys.write_fd(out_file_fd, &chunk[..n]) {
                            let _ = sys.close_fd(out_file_fd);
                            return Err(e);
                        }
                        remaining -= n as u64;
                    }
                    let _ = read_byte(sys)?; // trailing NUL
                    let final_mode = if preserve { safe_mode } else { safe_mode & 0o0666 };
                    let _ = sys.fchmod_fd(out_file_fd, final_mode);
                    if preserve {
                        if let Some((at, mt)) = pending_mtime.take() {
                            let _ = sys.utimensat_path(
                                Some(out_file_fd),
                                None,
                                Some([(at, 0), (mt, 0)]),
                                false,
                            );
                        }
                    }
                    sys.close_fd(out_file_fd)?;
                    send_ack(sys)?;
                }
            }
            _ => return Err(22),
        }
    }
    Ok(())
}

fn split_rcp_remote(spec: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let colon = spec.iter().position(|&b| b == b':')?;
    let host_part = &spec[..colon];
    if host_part.contains(&b'/') {
        return None;
    }
    let path_part = &spec[colon + 1..];
    match host_part.iter().position(|&b| b == b'@') {
        Some(at) => Some((&host_part[..at], &host_part[at + 1..], path_part)),
        None => Some((b"", host_part, path_part)),
    }
}

fn applet_rcp(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut from_mode = false;
    let mut to_mode = false;
    let mut recursive = false;
    let mut preserve = false;
    let mut target_dir: Option<Vec<u8>> = None;
    let mut family_pref = 0u8;

    for (k, v) in opts {
        match k.as_slice() {
            b"f" | b"from" => from_mode = true,
            b"t" | b"to" => to_mode = true,
            b"r" | b"recursive" => recursive = true,
            b"p" | b"preserve" => preserve = true,
            b"d" | b"target-directory" => target_dir = v.clone(),
            b"4" | b"ipv4" => family_pref = 4,
            b"6" | b"ipv6" => family_pref = 6,
            _ => {}
        }
    }

    if from_mode {
        for p in pos {
            if rcp_send_tree(sys, None, None, p, recursive, preserve).is_err() {
                return 1;
            }
        }
        return 0;
    }

    if to_mode {
        let Some(dst) = pos.first() else {
            return simple_err(sys, prog, b"missing destination", 1);
        };
        let is_dir = target_dir.is_some()
            || sys.read_dir(dst).is_ok()
            || sys.stat(dst, true).map(|s| (s.mode & 0o170000) == 0o040000).unwrap_or(false);
        if rcp_recv_sink(sys, None, None, dst, is_dir, preserve).is_err() {
            return 1;
        }
        return 0;
    }

    if pos.len() < 2 {
        return simple_err(sys, prog, b"not enough arguments", 1);
    }

    let locuser = sys.env_var(b"USER").unwrap_or_else(|| b"root".to_vec());
    let (srcs, dst) = (&pos[..pos.len() - 1], &pos[pos.len() - 1]);
    if let Some((ruser, rhost, rpath)) = split_rcp_remote(dst) {
        let remuser = if ruser.is_empty() { locuser.as_slice() } else { ruser };
        let mut rcmd = b"rcp ".to_vec();
        if recursive {
            rcmd.extend_from_slice(b"-r ");
        }
        if preserve {
            rcmd.extend_from_slice(b"-p ");
        }
        rcmd.extend_from_slice(b"-t ");
        rcmd.extend_from_slice(if rpath.is_empty() { b"." } else { rpath });
        let Ok((fd, err_fd)) = rsh_wire_exec(sys, rhost, 514, &locuser, remuser, &rcmd, family_pref, false) else {
            return simple_err(sys, prog, b"remote rcp connection failed", 1);
        };
        let mut ack = [0u8; 1];
        let _ = sock_read_with_timeout(sys, fd, &mut ack, 5000);
        for s in srcs {
            if rcp_send_tree(sys, Some(fd), Some(fd), s, recursive, preserve).is_err() {
                if let Some(efd) = err_fd {
                    let _ = sys.close_fd(efd);
                }
                let _ = sys.close_fd(fd);
                return 1;
            }
        }
        if let Some(efd) = err_fd {
            let _ = sys.close_fd(efd);
        }
        let _ = sys.close_fd(fd);
        return 0;
    }

    for src in srcs {
        if let Some((ruser, rhost, rpath)) = split_rcp_remote(src) {
            let remuser = if ruser.is_empty() { locuser.as_slice() } else { ruser };
            let mut rcmd = b"rcp ".to_vec();
            if recursive {
                rcmd.extend_from_slice(b"-r ");
            }
            if preserve {
                rcmd.extend_from_slice(b"-p ");
            }
            rcmd.extend_from_slice(b"-f ");
            rcmd.extend_from_slice(rpath);
            let Ok((fd, err_fd)) = rsh_wire_exec(sys, rhost, 514, &locuser, remuser, &rcmd, family_pref, false) else {
                return simple_err(sys, prog, b"remote rcp connection failed", 1);
            };
            let is_dir = srcs.len() > 1
                || sys.read_dir(dst).is_ok()
                || sys.stat(dst, true).map(|s| (s.mode & 0o170000) == 0o040000).unwrap_or(false);
            let res = rcp_recv_sink(sys, Some(fd), Some(fd), dst, is_dir, preserve);
            if let Some(efd) = err_fd {
                let _ = sys.close_fd(efd);
            }
            let _ = sys.close_fd(fd);
            if res.is_err() {
                return 1;
            }
        } else {
            let Ok(data) = sys.read_file(src) else {
                return simple_err(sys, prog, b"cannot open source file", 1);
            };
            let is_dir = srcs.len() > 1
                || sys.read_dir(dst).is_ok()
                || sys.stat(dst, true).map(|s| (s.mode & 0o170000) == 0o040000).unwrap_or(false);
            let target = if is_dir {
                let bname = src.rsplit(|&b| b == b'/').next().unwrap_or(src);
                path_join(dst, bname)
            } else {
                dst.clone()
            };
            if write_file_all(sys, &target, &data).is_err() {
                return simple_err(sys, prog, b"cannot write destination file", 1);
            }
        }
    }
    0
}

// ============================================================================
// talk & talkd (ntalk UDP CTL_MSG + TCP rendezvous)
// ============================================================================

const TALK_VERSION: u8 = 1;
const TALK_LEAVE_INVITE: u8 = 0;
const TALK_LOOK_UP: u8 = 1;
const TALK_DELETE: u8 = 2;
const TALK_ANNOUNCE: u8 = 3;

const TALK_SUCCESS: u8 = 0;
const TALK_NOT_HERE: u8 = 1;
const TALK_FAILED: u8 = 2;

fn encode_osockaddr_v4(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    out[2..4].copy_from_slice(&port.to_be_bytes());
    out[4..8].copy_from_slice(&ip);
    out
}

fn decode_osockaddr_v4(buf: &[u8]) -> ([u8; 4], u16) {
    if buf.len() < 8 {
        return ([0; 4], 0);
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let ip = [buf[4], buf[5], buf[6], buf[7]];
    (ip, port)
}

fn encode_talk_ctl_msg(
    msg_type: u8,
    id_num: u32,
    tcp_addr: ([u8; 4], u16),
    ctl_addr: ([u8; 4], u16),
    pid: i32,
    l_name: &[u8],
    r_name: &[u8],
    r_tty: &[u8],
) -> [u8; 84] {
    let mut pkt = [0u8; 84];
    pkt[0] = TALK_VERSION;
    pkt[1] = msg_type;
    pkt[4..8].copy_from_slice(&id_num.to_be_bytes());
    pkt[8..24].copy_from_slice(&encode_osockaddr_v4(tcp_addr.0, tcp_addr.1));
    pkt[24..40].copy_from_slice(&encode_osockaddr_v4(ctl_addr.0, ctl_addr.1));
    pkt[40..44].copy_from_slice(&pid.to_be_bytes());
    let l_len = l_name.len().min(11);
    pkt[44..44 + l_len].copy_from_slice(&l_name[..l_len]);
    let r_len = r_name.len().min(11);
    pkt[56..56 + r_len].copy_from_slice(&r_name[..r_len]);
    let t_len = r_tty.len().min(15);
    pkt[68..68 + t_len].copy_from_slice(&r_tty[..t_len]);
    pkt
}

fn encode_talk_ctl_resp(msg_type: u8, answer: u8, id_num: u32, addr: ([u8; 4], u16)) -> [u8; 24] {
    let mut pkt = [0u8; 24];
    pkt[0] = TALK_VERSION;
    pkt[1] = msg_type;
    pkt[2] = answer;
    pkt[4..8].copy_from_slice(&id_num.to_be_bytes());
    pkt[8..24].copy_from_slice(&encode_osockaddr_v4(addr.0, addr.1));
    pkt
}

fn applet_talk(
    prog: &[u8],
    _opts: &[(Vec<u8>, Option<Vec<u8>>)],
    pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    if pos.is_empty() {
        write_stream(sys, false, b"Usage: talk user [ttyname]\n");
        return 255;
    }
    let person = &pos[0];
    let tty = pos.get(1).map(|t| t.as_slice()).unwrap_or(b"");
    let (ruser, rhost) = match person.iter().position(|&b| b == b'@') {
        Some(idx) => (&person[..idx], &person[idx + 1..]),
        None => (person.as_slice(), b"127.0.0.1".as_slice()),
    };
    let luser = sys.env_var(b"USER").unwrap_or_else(|| b"user".to_vec());
    let Ok(addrs) = resolve_host_addrs(sys, rhost, 4) else {
        return simple_err(sys, prog, b"unknown host", 1);
    };
    let Some(&IpAddr::V4(remote_ip)) = addrs.first() else {
        return simple_err(sys, prog, b"no IPv4 address for host", 1);
    };

    let Ok((ctl_fd, ctl_port)) = udp_bind_v4(sys, [0, 0, 0, 0], 0) else {
        return simple_err(sys, prog, b"cannot bind UDP control socket", 1);
    };
    let Ok((tcp_lfd, tcp_port)) = tcp_listen_v4(sys, [0, 0, 0, 0], 0, 1) else {
        let _ = sys.close_fd(ctl_fd);
        return simple_err(sys, prog, b"cannot bind TCP rendezvous socket", 1);
    };

    let pid = sys.getpid();
    let local_ip = [127, 0, 0, 1];
    let lookup_pkt = encode_talk_ctl_msg(
        TALK_LOOK_UP,
        0,
        (local_ip, tcp_port),
        (local_ip, ctl_port),
        pid,
        &luser,
        ruser,
        tty,
    );
    let _ = sys.net_sendto_v4(ctl_fd, &lookup_pkt, 0, SockAddrIn4 { ip: remote_ip, port: 518 });

    let mut rbuf = [0u8; 64];
    let mut stream_fd: Option<i32> = None;
    if let Ok((rn, _, _)) = sys.net_recvfrom(ctl_fd, &mut rbuf, 0, 2000) {
        if rn >= 24 && rbuf[0] == TALK_VERSION && rbuf[2] == TALK_SUCCESS {
            let (peer_ip, peer_port) = decode_osockaddr_v4(&rbuf[8..24]);
            if peer_port > 0 {
                if let Ok(cfd) = sys.net_socket(AF_INET, SOCK_STREAM, 0) {
                    if sys
                        .net_connect_v4(cfd, SockAddrIn4 { ip: peer_ip, port: peer_port }, 5000)
                        .is_ok()
                    {
                        stream_fd = Some(cfd);
                    } else {
                        let _ = sys.close_fd(cfd);
                    }
                }
            }
        }
    }

    if stream_fd.is_none() {
        let leave_pkt = encode_talk_ctl_msg(
            TALK_LEAVE_INVITE,
            0,
            (local_ip, tcp_port),
            (local_ip, ctl_port),
            pid,
            &luser,
            ruser,
            tty,
        );
        let _ = sys.net_sendto_v4(ctl_fd, &leave_pkt, 0, SockAddrIn4 { ip: local_ip, port: 518 });
        let ann_pkt = encode_talk_ctl_msg(
            TALK_ANNOUNCE,
            0,
            (local_ip, tcp_port),
            (local_ip, ctl_port),
            pid,
            &luser,
            ruser,
            tty,
        );
        let _ = sys.net_sendto_v4(ctl_fd, &ann_pkt, 0, SockAddrIn4 { ip: remote_ip, port: 518 });
        if let Ok((cfd, _, _)) = sys.net_accept(tcp_lfd, 5000) {
            stream_fd = Some(cfd);
        }
    }
    let _ = sys.close_fd(tcp_lfd);
    let _ = sys.close_fd(ctl_fd);

    if let Some(sfd) = stream_fd {
        relay_client_streams(sys, sfd, None, true);
        let _ = sys.close_fd(sfd);
        0
    } else {
        simple_err(sys, prog, b"no response from talk daemon", 1)
    }
}

struct TalkInvite {
    id_num: u32,
    l_name: Vec<u8>,
    r_name: Vec<u8>,
    addr: ([u8; 4], u16),
    expires_sec: i64,
}

fn applet_talkd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    _pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut ttl_sec = 30i64;
    let mut port_opt: Option<u16> = None;
    for (k, v) in opts {
        match k.as_slice() {
            b"r" | b"request-ttl" => {
                if let Some(val) = v {
                    ttl_sec = parse_pos_u64(val).unwrap_or(30) as i64;
                }
            }
            b"p" | b"port" => {
                if let Some(val) = v {
                    port_opt = parse_port_u16(val);
                }
            }
            _ => {}
        }
    }

    let (fd, owned) = if let Some(p) = port_opt {
        match udp_bind_v4(sys, [0, 0, 0, 0], p) {
            Ok((f, _)) => (f, true),
            Err(e) => return simple_err(sys, prog, b"cannot bind talkd port", e.max(1)),
        }
    } else {
        (0, false)
    };

    let mut invites: Vec<TalkInvite> = Vec::new();
    let mut next_id = 1u32;
    let mut buf = [0u8; 128];

    loop {
        match sys.net_recvfrom(fd, &mut buf, 0, 5000) {
            Ok((rn, peer, peer_port)) => {
                if rn < 84 || buf[0] != TALK_VERSION {
                    continue;
                }
                let now = sys.clock_realtime_sec().unwrap_or(0);
                invites.retain(|inv| inv.expires_sec >= now);
                let msg_type = buf[1];
                let req_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let tcp_addr = decode_osockaddr_v4(&buf[8..24]);
                let ctl_addr = decode_osockaddr_v4(&buf[24..40]);
                let l_name = buf[44..56].split(|&b| b == 0).next().unwrap_or(b"").to_vec();
                let r_name = buf[56..68].split(|&b| b == 0).next().unwrap_or(b"").to_vec();

                let resp = match msg_type {
                    TALK_LOOK_UP => {
                        if let Some(inv) = invites
                            .iter()
                            .find(|i| i.l_name == r_name && i.r_name == l_name)
                        {
                            encode_talk_ctl_resp(TALK_LOOK_UP, TALK_SUCCESS, inv.id_num, inv.addr)
                        } else {
                            encode_talk_ctl_resp(TALK_LOOK_UP, TALK_NOT_HERE, 0, ([0; 4], 0))
                        }
                    }
                    TALK_LEAVE_INVITE => {
                        let id = next_id;
                        next_id = next_id.wrapping_add(1);
                        invites.push(TalkInvite {
                            id_num: id,
                            l_name,
                            r_name,
                            addr: tcp_addr,
                            expires_sec: now + ttl_sec,
                        });
                        encode_talk_ctl_resp(TALK_LEAVE_INVITE, TALK_SUCCESS, id, ([0; 4], 0))
                    }
                    TALK_DELETE => {
                        let before = invites.len();
                        invites.retain(|i| i.id_num != req_id);
                        let ans = if invites.len() < before {
                            TALK_SUCCESS
                        } else {
                            TALK_NOT_HERE
                        };
                        encode_talk_ctl_resp(TALK_DELETE, ans, req_id, ([0; 4], 0))
                    }
                    TALK_ANNOUNCE => {
                        encode_talk_ctl_resp(TALK_ANNOUNCE, TALK_SUCCESS, req_id, tcp_addr)
                    }
                    _ => encode_talk_ctl_resp(msg_type, TALK_FAILED, 0, ([0; 4], 0)),
                };
                let dst_ip = if peer.len() >= 4 {
                    [peer[0], peer[1], peer[2], peer[3]]
                } else {
                    ctl_addr.0
                };
                let dst_port = if ctl_addr.1 > 0 { ctl_addr.1 } else { peer_port };
                let _ = sys.net_sendto_v4(
                    fd,
                    &resp,
                    0,
                    SockAddrIn4 {
                        ip: dst_ip,
                        port: dst_port,
                    },
                );
                if !owned {
                    break;
                }
            }
            Err(e) if is_timeout_err(e) || e == 4 => {
                if !owned {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if owned {
        let _ = sys.close_fd(fd);
    }
    0
}

// ============================================================================
// uucpd
// ============================================================================

fn uucpd_serve_conn(sys: &mut dyn Sys, fd: i32, uucico: &[u8]) {
    if sock_write_all(sys, fd, b"login: ").is_err() {
        return;
    }
    let mut reader = LineSockReader::new(fd);
    let Ok(Some(user)) = reader.read_line(sys, 10000) else {
        return;
    };
    if sock_write_all(sys, fd, b"Password: ").is_err() {
        return;
    }
    let Ok(Some(pass)) = reader.read_line(sys, 10000) else {
        return;
    };
    let u = user.trim_ascii();
    let p = pass.strip_suffix(b"\r").unwrap_or(&pass);
    let Ok((uid, gid, home, shell)) = crate::shadow::verify_user_password(sys, None, u, p) else {
        let _ = sock_write_all(sys, fd, b"Login incorrect.\r\n");
        return;
    };
    let argv = [uucico, b"-l".as_slice()];
    if let Ok((_, out, err)) =
        fork_exec_as_user_stdio(sys, u, uid, gid, &home, &shell, uucico, &argv, None)
    {
        let _ = sock_write_all(sys, fd, &out);
        let _ = sock_write_all(sys, fd, &err);
    }
}

fn applet_uucpd(
    prog: &[u8],
    opts: &[(Vec<u8>, Option<Vec<u8>>)],
    _pos: &[Vec<u8>],
    sys: &mut dyn Sys,
) -> i32 {
    let mut uucico = b"/usr/local/libexec/uucp/uucico".to_vec();
    let mut daemon = false;
    let mut port = 540u16;
    for (k, v) in opts {
        match k.as_slice() {
            b"u" | b"uucico" => {
                if let Some(val) = v {
                    uucico = val.clone();
                }
            }
            b"D" | b"daemon" => daemon = true,
            b"p" | b"port" => {
                if let Some(val) = v {
                    if let Some(p) = parse_port_u16(val) {
                        port = p;
                        daemon = true;
                    }
                }
            }
            _ => {}
        }
    }
    if !daemon {
        uucpd_serve_conn(sys, 0, &uucico);
        return 0;
    }
    let (lfd, _) = match tcp_listen_v4(sys, [0, 0, 0, 0], port, 16) {
        Ok(s) => s,
        Err(e) => return simple_err(sys, prog, b"cannot bind uucpd listener", e.max(1)),
    };
    loop {
        match sys.net_accept(lfd, 5000) {
            Ok((cfd, _, _)) => {
                uucpd_serve_conn(sys, cfd, &uucico);
                let _ = sys.close_fd(cfd);
            }
            Err(e) if is_timeout_err(e) || e == 4 => continue,
            Err(_) => break,
        }
    }
    let _ = sys.close_fd(lfd);
    0
}

// ============================================================================
// Applet Dispatcher
// ============================================================================

fn run_inet_applet(canon: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (opts, pos) = match parse_inet_args(canon, prog, args, sys) {
        ParsedAction::Continue(o, p) => (o, p),
        ParsedAction::Exit(rc) => return rc,
    };

    match canon {
        b"hostname" => applet_hostname(prog, &opts, &pos, sys),
        b"dnsdomainname" => applet_dnsdomainname(prog, sys),
        b"ifconfig" => applet_ifconfig(prog, &opts, &pos, sys),
        b"ping" | b"ping6" => applet_ping_impl(canon, prog, &opts, &pos, sys),
        b"traceroute" => applet_traceroute(prog, &opts, &pos, sys),
        b"whois" => applet_whois(prog, &opts, &pos, sys),
        b"tftp" => applet_tftp(prog, &opts, &pos, sys),
        b"tftpd" => applet_tftpd(prog, &opts, &pos, sys),
        b"ftp" => applet_ftp(prog, &opts, &pos, sys),
        b"ftpd" => applet_ftpd(prog, &opts, &pos, sys),
        b"telnet" => applet_telnet(prog, &opts, &pos, sys),
        b"telnetd" => applet_telnetd(prog, &opts, &pos, sys),
        b"syslogd" => applet_syslogd(prog, &opts, &pos, sys),
        b"logger" => applet_inetutils_logger(prog, &opts, &pos, sys),
        b"inetd" => applet_inetd(prog, &opts, &pos, sys),
        b"rexec" => applet_rexec(prog, &opts, &pos, sys),
        b"rexecd" => applet_rexecd(prog, &opts, &pos, sys),
        b"rsh" => applet_rsh(prog, &opts, &pos, sys),
        b"rshd" => applet_rshd(prog, &opts, &pos, sys),
        b"rlogin" => applet_rlogin(prog, &opts, &pos, sys),
        b"rlogind" => applet_rlogind(prog, &opts, &pos, sys),
        b"rcp" => applet_rcp(prog, &opts, &pos, sys),
        b"talk" => applet_talk(prog, &opts, &pos, sys),
        b"talkd" => applet_talkd(prog, &opts, &pos, sys),
        b"uucpd" => applet_uucpd(prog, &opts, &pos, sys),
        _ => 1,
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

// ============================================================================
// Loopback (127.0.0.1 ephemeral port) + MockSys Tests
// ============================================================================

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::collections::VecDeque;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{FileKind, FileStat, StatFsInfo, UtsName};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    #[derive(Clone)]
    struct DgramPacket {
        data: Vec<u8>,
        src_ip: Vec<u8>,
        src_port: u16,
    }

    struct StreamEndpoint {
        rx: VecDeque<u8>,
        closed: bool,
        peer_id: Option<usize>,
    }

    enum VirtSockKind {
        Udp {
            bound_port: Option<u16>,
            rx: VecDeque<DgramPacket>,
        },
        TcpListener {
            bound_port: u16,
            backlog: VecDeque<(usize, Vec<u8>, u16)>,
        },
        TcpStream {
            endpoint_id: usize,
            _peer_ip: Vec<u8>,
            peer_port: u16,
        },
        UnixDgram {
            bound_path: Option<Vec<u8>>,
            peer_path: Option<Vec<u8>>,
            rx: VecDeque<DgramPacket>,
        },
        Icmp {
            is_v6: bool,
            rx: VecDeque<DgramPacket>,
        },
    }

    struct VirtSock {
        kind: VirtSockKind,
        closed: bool,
    }

    struct LoopbackHub {
        socks: BTreeMap<i32, VirtSock>,
        endpoints: Vec<StreamEndpoint>,
        next_sock_id: i32,
        next_ephemeral_port: u16,
        shutdown: bool,
        files: BTreeMap<Vec<u8>, Vec<u8>>,
        dirs: Vec<Vec<u8>>,
    }

    impl LoopbackHub {
        fn new() -> Self {
            Self {
                socks: BTreeMap::new(),
                endpoints: Vec::new(),
                next_sock_id: 1000,
                next_ephemeral_port: 49152,
                shutdown: false,
                files: BTreeMap::new(),
                dirs: vec![b"/".to_vec(), b"/tmp".to_vec(), b"/var/log".to_vec()],
            }
        }

        fn alloc_port(&mut self) -> u16 {
            loop {
                let p = self.next_ephemeral_port;
                self.next_ephemeral_port = if p >= 65000 { 49152 } else { p + 1 };
                let in_use = self.socks.values().any(|s| match &s.kind {
                    VirtSockKind::Udp { bound_port: Some(bp), .. } => *bp == p,
                    VirtSockKind::TcpListener { bound_port: bp, .. } => *bp == p,
                    _ => false,
                });
                if !in_use {
                    return p;
                }
            }
        }

        fn alloc_sock(&mut self, kind: VirtSockKind) -> i32 {
            let id = self.next_sock_id;
            self.next_sock_id += 1;
            self.socks.insert(id, VirtSock { kind, closed: false });
            id
        }

        fn new_tcp_pair(&mut self) -> (usize, usize) {
            let a = self.endpoints.len();
            self.endpoints.push(StreamEndpoint {
                rx: VecDeque::new(),
                closed: false,
                peer_id: Some(a + 1),
            });
            let b = self.endpoints.len();
            self.endpoints.push(StreamEndpoint {
                rx: VecDeque::new(),
                closed: false,
                peer_id: Some(a),
            });
            (a, b)
        }
    }

    struct SharedHub {
        hub: Mutex<LoopbackHub>,
        cv: Condvar,
    }

    impl SharedHub {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                hub: Mutex::new(LoopbackHub::new()),
                cv: Condvar::new(),
            })
        }

        fn trigger_shutdown(&self) {
            let mut h = self.hub.lock().unwrap();
            h.shutdown = true;
            for ep in &mut h.endpoints {
                ep.closed = true;
            }
            self.cv.notify_all();
        }
    }

    struct LoopbackSys {
        mock: MockSys,
        shared: Arc<SharedHub>,
        start: Instant,
        exec_handler: Option<fn(&[u8], &[&[u8]], &[u8]) -> (i32, Vec<u8>, Vec<u8>)>,
    }

    impl LoopbackSys {
        fn new(shared: Arc<SharedHub>) -> Self {
            Self {
                mock: MockSys::default(),
                shared,
                start: Instant::now(),
                exec_handler: None,
            }
        }

        fn is_sock(&self, fd: i32) -> bool {
            let h = self.shared.hub.lock().unwrap();
            h.socks.contains_key(&fd)
        }
    }

    impl Sys for LoopbackSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> {
            self.mock.write_stdout(data)
        }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> {
            self.mock.write_stderr(data)
        }
        fn flush_stdout(&mut self) -> Result<(), i32> {
            self.mock.flush_stdout()
        }
        fn is_tty(&self, fd: i32) -> bool {
            self.mock.is_tty(fd)
        }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> {
            self.mock.tty_name(fd)
        }
        fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
            self.mock.link(oldpath, newpath)
        }
        fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            h.files.remove(path);
            let _ = self.mock.unlink(path);
            Ok(())
        }
        fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
            if let Ok(d) = self.mock.read_file(path) {
                return Ok(d);
            }
            let h = self.shared.hub.lock().unwrap();
            h.files.get(path).cloned().ok_or(2)
        }
        fn geteuid(&self) -> u32 {
            self.mock.geteuid()
        }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.mock.env_vars()
        }
        fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
            self.mock.env_var(name)
        }
        fn uname(&self) -> Result<UtsName, i32> {
            self.mock.uname()
        }
        fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> {
            if let Some(ref mut u) = self.mock.utsname {
                u.nodename = name.to_vec();
                Ok(())
            } else {
                self.mock.sethostname(name)
            }
        }
        fn get_niceness(&self) -> Result<i32, i32> {
            self.mock.get_niceness()
        }
        fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> {
            self.mock.set_niceness(niceval)
        }
        fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
            self.mock.execvp(file, argv)
        }
        fn nproc(&self, all: bool) -> usize {
            self.mock.nproc(all)
        }
        fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
            self.mock.readlink(path)
        }
        fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> {
            self.mock.lstat_kind(path)
        }
        fn getcwd(&self) -> Result<Vec<u8>, i32> {
            self.mock.getcwd()
        }
        fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> {
            thread::sleep(Duration::from_secs(secs) + Duration::from_nanos(nsecs as u64));
            Ok(())
        }
        fn sync_all(&mut self) {
            self.mock.sync_all();
        }
        fn sync_file(&mut self, path: &[u8], mode: rustbox_sys::SyncMode) -> Result<(), (rustbox_sys::SyncStep, i32)> {
            self.mock.sync_file(path, mode)
        }
        fn clock_realtime_sec(&self) -> Result<i64, i32> {
            Ok(1_700_000_000)
        }
        fn process_exists(&self, pid: i32) -> bool {
            self.mock.process_exists(pid)
        }
        fn get_umask(&mut self) -> u32 {
            self.mock.get_umask()
        }
        fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.mock.mkfifo(path, mode)
        }
        fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> {
            self.mock.mknod(path, kind_and_mode, dev)
        }
        fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.mock.lchmod(path, mode)
        }
        fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            self.mock.read_stdin(buf)
        }
        fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
            if let Ok(st) = self.mock.stat(path, follow_symlinks) {
                return Ok(st);
            }
            let h = self.shared.hub.lock().unwrap();
            if let Some(d) = h.files.get(path) {
                return Ok(FileStat {
                    mode: 0o100644,
                    size: d.len() as i64,
                    ..Default::default()
                });
            }
            if h.dirs.iter().any(|d| d.as_slice() == path) {
                return Ok(FileStat {
                    mode: 0o040755,
                    ..Default::default()
                });
            }
            Err(2)
        }
        fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> {
            self.mock.statfs_namelen(path)
        }
        fn getuid(&self) -> u32 {
            self.mock.getuid()
        }
        fn getgid(&self) -> u32 {
            self.mock.getgid()
        }
        fn getegid(&self) -> u32 {
            self.mock.getegid()
        }
        fn getgroups(&self) -> Result<Vec<u32>, i32> {
            self.mock.getgroups()
        }
        fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> {
            self.mock.getrandom(buf)
        }
        fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.mock.create_file_excl(path, mode)
        }
        fn mkdir(&mut self, path: &[u8], _mode: u32) -> Result<(), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            if !h.dirs.iter().any(|d| d.as_slice() == path) {
                h.dirs.push(path.to_vec());
            }
            Ok(())
        }
        fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            if let Some(pos) = h.dirs.iter().position(|d| d.as_slice() == path) {
                h.dirs.remove(pos);
                Ok(())
            } else {
                Err(2)
            }
        }
        fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> {
            self.mock.open_truncate_target(path, no_create)
        }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> {
            self.mock.fstat_fd(fd)
        }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
            self.mock.lseek_end(fd)
        }
        fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> {
            self.mock.ftruncate_fd(fd, size)
        }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            if let Some(mut s) = h.socks.remove(&fd) {
                s.closed = true;
                if let VirtSockKind::TcpStream { endpoint_id, .. } = s.kind {
                    if let Some(peer_id) = h.endpoints.get(endpoint_id).and_then(|e| e.peer_id) {
                        h.endpoints[peer_id].closed = true;
                    }
                    h.endpoints[endpoint_id].closed = true;
                }
                self.shared.cv.notify_all();
                return Ok(());
            }
            drop(h);
            self.mock.close_fd(fd)
        }
        fn execvp_with_env(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])]) -> i32 {
            self.mock.execvp_with_env(file, argv, env_overrides)
        }
        fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> {
            self.mock.kill_signal(pid, sig)
        }
        fn ignore_signal(&mut self, sig: i32) {
            self.mock.ignore_signal(sig);
        }
        fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.mock.open_file_read(path)
        }
        fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
            if self.is_sock(fd) {
                let mut h = self.shared.hub.lock().unwrap();
                let deadline = Instant::now() + Duration::from_millis(5000);
                loop {
                    let ep_id = match h.socks.get(&fd).map(|s| &s.kind) {
                        Some(VirtSockKind::TcpStream { endpoint_id, .. }) => *endpoint_id,
                        _ => return Err(9),
                    };
                    if !h.endpoints[ep_id].rx.is_empty() {
                        let mut n = 0;
                        while n < buf.len() {
                            if let Some(b) = h.endpoints[ep_id].rx.pop_front() {
                                buf[n] = b;
                                n += 1;
                            } else {
                                break;
                            }
                        }
                        return Ok(n);
                    }
                    if h.endpoints[ep_id].closed || h.shutdown {
                        return Ok(0);
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(110);
                    }
                    let (guard, _) = self.shared.cv.wait_timeout(h, rem).unwrap();
                    h = guard;
                }
            }
            self.mock.read_fd(fd, buf)
        }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
            if !append {
                let mut h = self.shared.hub.lock().unwrap();
                h.files.insert(path.to_vec(), Vec::new());
            }
            self.mock.open_write_target(path, append)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            if self.is_sock(fd) {
                let mut h = self.shared.hub.lock().unwrap();
                enum Target {
                    TcpPeer(usize),
                    UnixPath(Vec<u8>),
                }
                let tgt = match h.socks.get(&fd).map(|s| &s.kind) {
                    Some(VirtSockKind::TcpStream { endpoint_id, .. }) => {
                        let pid = h.endpoints[*endpoint_id].peer_id.ok_or(32)?;
                        if h.endpoints[pid].closed {
                            return Err(32);
                        }
                        Target::TcpPeer(pid)
                    }
                    Some(VirtSockKind::UnixDgram { peer_path: Some(p), .. }) => Target::UnixPath(p.clone()),
                    _ => return Err(9),
                };
                match tgt {
                    Target::TcpPeer(pid) => {
                        h.endpoints[pid].rx.extend(data.iter().copied());
                    }
                    Target::UnixPath(path) => {
                        for sock in h.socks.values_mut() {
                            if let VirtSockKind::UnixDgram { bound_path: Some(bp), rx, .. } = &mut sock.kind {
                                if bp == &path {
                                    rx.push_back(DgramPacket {
                                        data: data.to_vec(),
                                        src_ip: Vec::new(),
                                        src_port: 0,
                                    });
                                    break;
                                }
                            }
                        }
                    }
                }
                self.shared.cv.notify_all();
                return Ok(());
            }
            let path = self.mock.open_fds.get(&fd).map(|s| s.path.clone());
            let res = self.mock.write_fd(fd, data);
            if res.is_ok() {
                if let Some(p) = path {
                    if let Some(d) = self.mock.files.get(&p) {
                        let mut h = self.shared.hub.lock().unwrap();
                        h.files.insert(p, d.clone());
                    }
                }
            }
            res
        }
        fn utimensat_path(&mut self, fd: Option<i32>, path: Option<&[u8]>, times: Option<[(i64, i64); 2]>, no_deref: bool) -> Result<(), i32> {
            self.mock.utimensat_path(fd, path, times, no_deref)
        }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
            Ok((1_700_000_000, 0))
        }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> {
            self.mock.clock_boottime_timespec()
        }
        fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> {
            self.mock.chroot_dir(path)
        }
        fn chdir(&mut self, path: &[u8]) -> Result<(), i32> {
            self.mock.chdir(path)?;
            if path.starts_with(b"/") {
                self.mock.cwd = path.to_vec();
            } else {
                let mut joined = self.mock.cwd.clone();
                if !joined.ends_with(b"/") {
                    joined.push(b'/');
                }
                joined.extend_from_slice(path);
                self.mock.cwd = joined;
            }
            Ok(())
        }
        fn setuid(&mut self, uid: u32) -> Result<(), i32> {
            self.mock.setuid(uid)
        }
        fn setgid(&mut self, gid: u32) -> Result<(), i32> {
            self.mock.setgid(gid)
        }
        fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> {
            self.mock.setgroups(gids)
        }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
            self.mock.lseek_cur(fd)
        }
        fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> {
            self.mock.lseek_set(fd, offset)
        }
        fn stdout_is_append(&self) -> bool {
            self.mock.stdout_is_append()
        }
        fn run_with_timeout(&mut self, command: &[u8], argv: &[&[u8]], timeout: Option<(u64, u32)>, kill_after: Option<(u64, u32)>, term_signal: i32, foreground: bool, verbose_term_msg: Option<&[u8]>, verbose_kill_msg: Option<&[u8]>) -> rustbox_sys::TimeoutOutcome {
            self.mock.run_with_timeout(command, argv, timeout, kill_after, term_signal, foreground, verbose_term_msg, verbose_kill_msg)
        }
        fn linkat_follow(&mut self, oldpath: &[u8], newpath: &[u8], follow_symlinks: bool) -> Result<(), i32> {
            self.mock.linkat_follow(oldpath, newpath, follow_symlinks)
        }
        fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> {
            self.mock.symlink(target, linkpath)
        }
        fn rename_noreplace(&mut self, oldpath: &[u8], newpath: &[u8], noreplace: bool) -> Result<(), i32> {
            self.mock.rename_noreplace(oldpath, newpath, noreplace)
        }
        fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.mock.euidaccess(path, mode)
        }
        fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
            let mut entries = Vec::new();
            let prefix = if path == b"/" { b"/".to_vec() } else {
                let mut p = path.to_vec();
                p.push(b'/');
                p
            };
            for k in self.mock.files.keys() {
                if let Some(rest) = k.strip_prefix(prefix.as_slice()) {
                    if !rest.is_empty() && !rest.contains(&b'/') {
                        entries.push((rest.to_vec(), 8));
                    }
                }
            }
            let h = self.shared.hub.lock().unwrap();
            for k in h.files.keys() {
                if let Some(rest) = k.strip_prefix(prefix.as_slice()) {
                    if !rest.is_empty() && !rest.contains(&b'/') && !entries.iter().any(|(n, _)| n == rest) {
                        entries.push((rest.to_vec(), 8));
                    }
                }
            }
            if entries.is_empty() && !self.mock.dirs.iter().any(|d| d.as_slice() == path) && !h.dirs.iter().any(|d| d.as_slice() == path) {
                return Err(2);
            }
            Ok(entries)
        }
        fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
            self.mock.open_shred_write(path, force)
        }
        fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.mock.open_dir_readonly(path)
        }
        fn fsync_fd(&mut self, _fd: i32, _data_only: bool) -> Result<(), i32> {
            Ok(())
        }
        fn statfs_info(&self, path: &[u8]) -> Result<StatFsInfo, i32> {
            self.mock.statfs_info(path)
        }
        fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.mock.chmod_path(path, mode)
        }
        fn open_dd_output(&mut self, path: &[u8], creat: bool, excl: bool, trunc: bool, append: bool) -> Result<i32, i32> {
            self.mock.open_dd_output(path, creat, excl, trunc, append)
        }
        fn run_filter_pipe(&mut self, shell_cmd: &[u8], file_env: &[u8], input: &[u8]) -> Result<i32, i32> {
            self.mock.run_filter_pipe(shell_cmd, file_env, input)
        }
        fn chown_path(&mut self, path: &[u8], uid: Option<u32>, gid: Option<u32>, deref: bool) -> Result<(), i32> {
            self.mock.chown_path(path, uid, gid, deref)
        }
        fn open_nohup_out(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.mock.open_nohup_out(path)
        }
        fn dup2_fd(&mut self, oldfd: i32, newfd: i32) -> Result<(), i32> {
            self.mock.dup2_fd(oldfd, newfd)
        }
        fn cpu_avx_support(&self) -> (bool, bool) {
            self.mock.cpu_avx_support()
        }
        fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
            self.mock.rename_exchange(oldpath, newpath)
        }
        fn open_create_mode(&mut self, path: &[u8], mode: u32, trunc: bool, excl: bool) -> Result<i32, i32> {
            if trunc {
                let mut h = self.shared.hub.lock().unwrap();
                h.files.insert(path.to_vec(), Vec::new());
            }
            self.mock.open_create_mode(path, mode, trunc, excl)
        }
        fn execvp_env_full(&mut self, file: &[u8], argv: &[&[u8]], env_exact: &[(&[u8], &[u8])], default_sigs: &[i32], ignore_sigs: &[i32], block_sigs: &[i32]) -> i32 {
            self.mock.execvp_env_full(file, argv, env_exact, default_sigs, ignore_sigs, block_sigs)
        }
        fn tcgetattr_fd(&self, fd: i32) -> Result<rustbox_sys::TermiosState, i32> {
            self.mock.tcgetattr_fd(fd)
        }
        fn tcsetattr_fd(&mut self, fd: i32, drain: bool, state: &rustbox_sys::TermiosState) -> Result<(), i32> {
            self.mock.tcsetattr_fd(fd, drain, state)
        }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> {
            self.mock.tiocgwinsz_fd(fd)
        }
        fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32> {
            self.mock.tiocswinsz_fd(fd, rows, cols)
        }
        fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> {
            self.mock.fadvise_fd(fd, offset, len, advice)
        }
        fn reboot_cad(&mut self, hard: bool) -> Result<(), i32> {
            self.mock.reboot_cad(hard)
        }
        fn setpgid_self(&mut self, foreground: bool) -> Result<(), (&'static [u8], i32)> {
            self.mock.setpgid_self(foreground)
        }
        fn setsid_exec(&mut self, force_fork: bool, wait_child: bool, ctty: bool, file: &[u8], argv: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> {
            self.mock.setsid_exec(force_fork, wait_child, ctty, file, argv)
        }
        fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.mock.open_file_rdwr(path)
        }
        fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> {
            self.mock.pread_fd(fd, buf, offset)
        }
        fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
            self.mock.fchmod_fd(fd, mode)
        }
        fn pivot_root_paths(&mut self, new_root: &[u8], put_old: &[u8]) -> Result<(), i32> {
            self.mock.pivot_root_paths(new_root, put_old)
        }
        fn blkpg_part(&mut self, fd: i32, op: i32, pno: i32, start_bytes: i64, length_bytes: i64) -> Result<(), i32> {
            self.mock.blkpg_part(fd, op, pno, start_bytes, length_bytes)
        }
        fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32> {
            self.mock.fsfreeze_fd(fd, freeze)
        }
        fn getpriority_who(&self, which: i32, who: u32) -> Result<i32, i32> {
            self.mock.getpriority_who(which, who)
        }
        fn setpriority_who(&mut self, which: i32, who: u32, prio: i32) -> Result<(), i32> {
            self.mock.setpriority_who(which, who, prio)
        }
        fn ioprio_get(&self, which: i32, who: i32) -> Result<i32, i32> {
            self.mock.ioprio_get(which, who)
        }
        fn ioprio_set(&mut self, which: i32, who: i32, ioprio: i32) -> Result<(), i32> {
            self.mock.ioprio_set(which, who, ioprio)
        }
        fn copy_file_range_fd(&mut self, fd_in: i32, off_in: &mut i64, fd_out: i32, off_out: &mut i64, len: usize) -> Result<usize, i32> {
            self.mock.copy_file_range_fd(fd_in, off_in, fd_out, off_out, len)
        }
        fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32> {
            self.mock.mount_move(src, target)
        }
        fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32> {
            self.mock.umount_flags(target, flags)
        }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> {
            self.mock.cleanup_old_root_if_initramfs(cfd)
        }
        fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
            self.mock.execv_direct(file, argv)
        }
        fn access_exec(&self, path: &[u8]) -> Result<(), i32> {
            self.mock.access_exec(path)
        }
        fn raw_ioctl(&mut self, fd: i32, set: bool, raw_minor: i32, block_major: u64, block_minor: u64) -> Result<(u64, u64), i32> {
            self.mock.raw_ioctl(fd, set, raw_minor, block_major, block_minor)
        }
        fn floppy_get_prm(&self, fd: i32) -> Result<rustbox_sys::FloppyParam, i32> {
            self.mock.floppy_get_prm(fd)
        }
        fn floppy_format_beg_end(&mut self, fd: i32, begin: bool) -> Result<(), i32> {
            self.mock.floppy_format_beg_end(fd, begin)
        }
        fn floppy_format_track(&mut self, fd: i32, head: u32, track: u32) -> Result<(), i32> {
            self.mock.floppy_format_track(fd, head, track)
        }
        fn getpid(&self) -> i32 {
            4242
        }
        fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32> {
            self.mock.sched_getaffinity_bytes(pid, mask)
        }
        fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32> {
            self.mock.sched_setaffinity_bytes(pid, mask)
        }
        fn sched_getattr_pid(&self, pid: i32) -> Result<rustbox_sys::SchedUclampAttr, i32> {
            self.mock.sched_getattr_pid(pid)
        }
        fn sched_setattr_pid(&mut self, pid: i32, attr: &rustbox_sys::SchedUclampAttr) -> Result<(), i32> {
            self.mock.sched_setattr_pid(pid, attr)
        }
        fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32> {
            self.mock.pidfd_open_pid(pid)
        }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> {
            self.mock.fstatfs_type(fd)
        }
        fn pidfd_ns_ioctl(&self, pidfd: i32, cmd: u64) -> Result<i32, i32> {
            self.mock.pidfd_ns_ioctl(pidfd, cmd)
        }
        fn timerfd_open_monotonic(&mut self, sec: i64, nsec: i64) -> Result<i32, (&'static [u8], i32)> {
            self.mock.timerfd_open_monotonic(sec, nsec)
        }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> {
            self.mock.epoll_create_cloexec()
        }
        fn epoll_add_in(&mut self, epfd: i32, fd: i32, tag: u64) -> Result<(), i32> {
            self.mock.epoll_add_in(epfd, fd, tag)
        }
        fn epoll_del_fd(&mut self, epfd: i32, fd: i32) -> Result<(), i32> {
            self.mock.epoll_del_fd(epfd, fd)
        }
        fn epoll_wait_one(&mut self, epfd: i32) -> Result<u64, i32> {
            self.mock.epoll_wait_one(epfd)
        }
        fn sysv_shmget(&mut self, key: i32, size: usize, shmflg: i32) -> Result<i32, i32> {
            self.mock.sysv_shmget(key, size, shmflg)
        }
        fn sysv_msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i32> {
            self.mock.sysv_msgget(key, msgflg)
        }
        fn sysv_semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i32> {
            self.mock.sysv_semget(key, nsems, semflg)
        }
        fn posix_mq_create(&mut self, name: &[u8], mode: u32) -> Result<(), i32> {
            self.mock.posix_mq_create(name, mode)
        }
        fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32> {
            self.mock.swapoff_path(path)
        }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> {
            self.mock.fcntl_pipe_getsz(fd)
        }
        fn fcntl_pipe_setsz(&mut self, fd: i32, size: i32) -> Result<i32, i32> {
            self.mock.fcntl_pipe_setsz(fd, size)
        }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> {
            self.mock.ioctl_fionread(fd)
        }
        fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
            self.mock.open_blkdiscard_fd(path, force)
        }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> {
            self.mock.blkdev_geometry(fd)
        }
        fn blkdev_discard_range(&mut self, fd: i32, act: u8, start: u64, len: u64) -> Result<(), i32> {
            self.mock.blkdev_discard_range(fd, act, start, len)
        }
        fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.mock.open_tunelp_fd(path)
        }
        fn ioctl_int_out(&self, fd: i32, req: u64, init: i32) -> Result<(i32, i32), i32> {
            self.mock.ioctl_int_out(fd, req, init)
        }
        fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32> {
            self.mock.ioctl_val(fd, req, val)
        }
        fn faccessat_nofollow(&self, path: &[u8]) -> Result<(), i32> {
            self.mock.faccessat_nofollow(path)
        }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> {
            self.mock.acquire_pwd_lock()
        }
        fn run_editor_wait(&mut self, editor: &[u8], argv0: &[u8], file_arg: &[u8]) -> Result<i32, i32> {
            self.mock.run_editor_wait(editor, argv0, file_arg)
        }
        fn run_pty_replay(&mut self, shell: &[u8], command: Option<&[u8]>, echo: bool, steps: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> {
            self.mock.run_pty_replay(shell, command, echo, steps)
        }
        fn prctl_sched_core(&mut self, cmd: i32, pid: i32, scope: i32) -> Result<u64, i32> {
            self.mock.prctl_sched_core(cmd, pid, scope)
        }
        fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.mock.open_wr_only_existing(path)
        }
        fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.mock.open_tty_wr_nonblock(path)
        }
        fn read_zcat_file(&mut self, path: &[u8]) -> Result<Vec<u8>, i32> {
            self.mock.read_zcat_file(path)
        }
        fn set_stdin_nonblock(&mut self, enable: bool, restore_flags: Option<i32>) -> Result<i32, i32> {
            self.mock.set_stdin_nonblock(enable, restore_flags)
        }
        fn blkpr_ioctl(&mut self, fd: i32, cmd_id: u8, key: u64, oldkey: u64, pr_type: u32, flags: u32) -> Result<i32, i32> {
            self.mock.blkpr_ioctl(fd, cmd_id, key, oldkey, pr_type, flags)
        }
        fn ldattach_run(&mut self, dev: &[u8], ldisc: i32, speed: i32, bits: u8, parity: u8, stop: u8, set_iflag: u32, clr_iflag: u32, intro: Option<&[u8]>, pause_secs: u32, gsm_mtu: u32, debug: bool, prog_name: &[u8]) -> Result<(), (u8, i32)> {
            self.mock.ldattach_run(dev, ldisc, speed, bits, parity, stop, set_iflag, clr_iflag, intro, pause_secs, gsm_mtu, debug, prog_name)
        }
        fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> {
            self.mock.open_ro_flags(path, nonblock)
        }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, kind: u8, init_val: i64, noptr: bool) -> Result<u64, i32> {
            self.mock.blockdev_ioctl_typed(fd, ioc, kind, init_val, noptr)
        }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> {
            self.mock.blkdev_get_size_bytes(fd)
        }
        fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> {
            self.mock.open_flock_file(path, mode_kind)
        }
        fn acquire_file_lock(&mut self, fd: i32, use_fcntl_ofd: bool, op: i32, nonblock: bool, start: i64, len: i64, timeout: Option<(i64, i64)>) -> Result<(), i32> {
            self.mock.acquire_file_lock(fd, use_fcntl_ofd, op, nonblock, start, len, timeout)
        }
        fn fork_exec_wait_flock(&mut self, close_fd: Option<i32>, cmd: &[u8], argv: &[&[u8]], program_name: &[u8]) -> Result<i32, i32> {
            self.mock.fork_exec_wait_flock(close_fd, cmd, argv, program_name)
        }
        fn page_size(&self) -> usize {
            self.mock.page_size()
        }
        fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> {
            self.mock.open_fallocate_file(path, create)
        }
        fn fallocate_fd(&mut self, fd: i32, mode: i32, offset: i64, len: i64, posix_mode: bool) -> Result<(), i32> {
            self.mock.fallocate_fd(fd, mode, offset, len, posix_mode)
        }
        fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
            self.mock.lseek_whence(fd, offset, whence)
        }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> {
            self.mock.cachestat_fd(fd)
        }
        fn mincore_resident_pages(&self, fd: i32, file_size: u64, page_size: usize) -> Result<u64, (u8, i32)> {
            self.mock.mincore_resident_pages(fd, file_size, page_size)
        }
        fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> {
            self.mock.sched_get_prio_range(policy)
        }
        fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)> {
            self.mock.sched_getscheduler_pid(pid)
        }
        fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32> {
            self.mock.sched_setscheduler_pid(pid, policy, prio)
        }
        fn open_rfkill(&mut self, rdonly: bool, nonblock: bool) -> Result<i32, (u8, i32)> {
            self.mock.open_rfkill(rdonly, nonblock)
        }
        fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32> {
            self.mock.personality_syscall(persona)
        }
        fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32> {
            self.mock.open_blkzone_dev(path, write, excl)
        }
        fn blkzone_report_ioctl(&self, fd: i32, sector: u64, nr_zones: u32) -> Result<Vec<rustbox_sys::BlkZoneInfo>, i32> {
            self.mock.blkzone_report_ioctl(fd, sector, nr_zones)
        }
        fn blkzone_range_ioctl(&mut self, fd: i32, op_cmd: u8, sector: u64, nr_sectors: u64) -> Result<(), i32> {
            self.mock.blkzone_range_ioctl(fd, op_cmd, sector, nr_sectors)
        }
        fn sysv_ipc_rmid(&mut self, kind: u8, id: i32) -> Result<(), i32> {
            self.mock.sysv_ipc_rmid(kind, id)
        }
        fn sysv_ipc_maxid(&self, kind: u8) -> Result<i32, i32> {
            self.mock.sysv_ipc_maxid(kind)
        }
        fn sysv_ipc_stat_id(&self, kind: u8, idx: i32) -> Result<(i32, i32), i32> {
            self.mock.sysv_ipc_stat_id(kind, idx)
        }
        fn posix_ipc_unlink(&mut self, kind: u8, name: &[u8]) -> Result<(), i32> {
            self.mock.posix_ipc_unlink(kind, name)
        }
        fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32> {
            self.mock.fitrim_ioctl(fd, start, len, minlen)
        }
        fn prlimit64_call(&mut self, pid: i32, resource: i32, new_lim: Option<(u64, u64)>) -> Result<(u64, u64), i32> {
            self.mock.prlimit64_call(pid, resource, new_lim)
        }
        fn rtc_read_time(&self, fd: i32) -> Result<rustbox_sys::RtcDateTime, i32> {
            self.mock.rtc_read_time(fd)
        }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<rustbox_sys::RtcWkalm, i32> {
            self.mock.rtc_wkalm_rd(fd)
        }
        fn rtc_wkalm_set(&mut self, fd: i32, enabled: bool, dt: &rustbox_sys::RtcDateTime) -> Result<(), i32> {
            self.mock.rtc_wkalm_set(fd, enabled, dt)
        }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &rustbox_sys::RtcDateTime, aie_on: bool) -> Result<(), i32> {
            self.mock.rtc_alarm_set(fd, dt, aie_on)
        }
        fn wdctl_read_info(&self, fd: i32) -> Result<rustbox_sys::WatchdogDevInfo, (&'static [u8], i32)> {
            self.mock.wdctl_read_info(fd)
        }
        fn wdctl_set_timeout(&mut self, fd: i32, timeout: i32) -> Result<i32, i32> {
            self.mock.wdctl_set_timeout(fd, timeout)
        }
        fn wdctl_set_pretimeout(&mut self, fd: i32, pretimeout: i32) -> Result<i32, i32> {
            self.mock.wdctl_set_pretimeout(fd, pretimeout)
        }
        fn wdctl_set_options(&mut self, fd: i32, flags: i32) -> Result<(), i32> {
            self.mock.wdctl_set_options(fd, flags)
        }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> {
            self.mock.wdctl_keepalive(fd)
        }
        fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32> {
            self.mock.kill_sigqueue(pid, sig, value)
        }
        fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32> {
            self.mock.pidfd_send_sig(pidfd, sig, value)
        }
        fn enosys_environ_addr(&self) -> u64 {
            self.mock.enosys_environ_addr()
        }
        fn enosys_exec(&mut self, bpf_insns: &[u8], file: &[u8], argv: &[&[u8]]) -> (u8, i32) {
            self.mock.enosys_exec(bpf_insns, file, argv)
        }
        fn sysv_ipc_ctl_buf(&self, kind: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32> {
            self.mock.sysv_ipc_ctl_buf(kind, id, cmd)
        }
        fn clock_gettime_id(&self, _clock_id: i32) -> Result<(i64, i64), i32> {
            let d = self.start.elapsed();
            Ok((d.as_secs() as i64, d.subsec_nanos() as i64))
        }
        fn clock_getres_id(&self, _clock_id: i32) -> Result<(i64, i64), i32> {
            Ok((0, 1))
        }
        fn unix_stream_call_uuidd(&mut self, socket_path: &[u8], req: &[u8], max_reply: usize) -> Result<Vec<u8>, (&'static [u8], i32)> {
            self.mock.unix_stream_call_uuidd(socket_path, req, max_reply)
        }
        fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32> {
            self.mock.tioclinux_ioctl(fd, arg)
        }
        fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32> {
            self.mock.klogctl_call(syslog_type, level)
        }
        fn unix_socket_connect(&mut self, socket_path: &[u8], _sock_mode: u8) -> Result<i32, i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let exists = h.socks.values().any(|s| {
                matches!(&s.kind, VirtSockKind::UnixDgram { bound_path: Some(p), .. } if p == socket_path)
            });
            if !exists {
                return Err(2);
            }
            Ok(h.alloc_sock(VirtSockKind::UnixDgram {
                bound_path: None,
                peer_path: Some(socket_path.to_vec()),
                rx: VecDeque::new(),
            }))
        }
        fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32> {
            self.mock.setns_fd(fd, nstype)
        }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> {
            self.mock.fchdir_fd(fd)
        }
        fn fork_exec_wait_ns(&mut self, file: &[u8], argv: &[&[u8]], env_exact: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> {
            self.mock.fork_exec_wait_ns(file, argv, env_exact)
        }
        fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32> {
            self.mock.prctl_op(option, arg2, arg3, arg4, arg5)
        }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> {
            self.mock.prctl_get_pdeathsig()
        }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> {
            self.mock.getresuid_ids()
        }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> {
            self.mock.getresgid_ids()
        }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
            self.mock.setresuid_ids(r, e, s)
        }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
            self.mock.setresgid_ids(r, e, s)
        }
        fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32> {
            self.mock.capget_v3(pid)
        }
        fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32> {
            self.mock.capset_v3(data)
        }
        fn mount_fs(&mut self, source: Option<&[u8]>, target: &[u8], fstype: Option<&[u8]>, flags: u64, data: Option<&[u8]>) -> Result<(), i32> {
            self.mock.mount_fs(source, target, fstype, flags, data)
        }
        fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32> {
            self.mock.klogctl_read_buf(syslog_type, buf)
        }
        fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32> {
            self.mock.swapon_path(path, swapflags)
        }
        fn unshare_flags(&mut self, flags: i32) -> Result<(), i32> {
            self.mock.unshare_flags(flags)
        }
        fn run_pty_script(&mut self, shell: &[u8], command: Option<&[u8]>, exec_argv: Option<&[&[u8]]>, echo: bool, out_fd: Option<i32>, max_bytes: Option<u64>, flush: bool) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.mock.run_pty_script(shell, command, exec_argv, echo, out_fd, max_bytes, flush)
        }
        fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> {
            self.mock.xattr_list(path, follow_symlinks)
        }
        fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32> {
            self.mock.xattr_get(path, name, follow_symlinks)
        }
        fn xattr_set(&mut self, path: &[u8], name: &[u8], value: &[u8], flags: i32, follow_symlinks: bool) -> Result<(), i32> {
            self.mock.xattr_set(path, name, value, flags, follow_symlinks)
        }
        fn xattr_remove(&mut self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<(), i32> {
            self.mock.xattr_remove(path, name, follow_symlinks)
        }
        fn netlink_dump_routes(&self, family: u8) -> Result<Vec<rustbox_sys::NetlinkRoute>, i32> {
            self.mock.netlink_dump_routes(family)
        }
        fn fork_exec_capture(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])], capture_stdout: bool, suppress_stderr: bool) -> Result<(i32, Vec<u8>), i32> {
            self.mock.fork_exec_capture(file, argv, env_overrides, capture_stdout, suppress_stderr)
        }
        fn fork_exec_stdio(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            _env_exact: Option<&[(&[u8], &[u8])]>,
            stdin_data: Option<&[u8]>,
            _capture_stdout: bool,
            _capture_stderr: bool,
            _cwd: Option<&[u8]>,
        ) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
            if let Some(h) = self.exec_handler {
                return Ok(h(file, argv, stdin_data.unwrap_or(b"")));
            }
            Err(38)
        }
        fn net_socket(&mut self, domain: i32, sock_type: i32, protocol: i32) -> Result<i32, i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let kind = match (domain, sock_type) {
                (AF_INET | AF_INET6, SOCK_DGRAM) if protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6 => {
                    VirtSockKind::Icmp { is_v6: domain == AF_INET6, rx: VecDeque::new() }
                }
                (AF_INET | AF_INET6, SOCK_RAW) => {
                    VirtSockKind::Icmp { is_v6: domain == AF_INET6, rx: VecDeque::new() }
                }
                (AF_INET | AF_INET6, SOCK_DGRAM) => {
                    VirtSockKind::Udp { bound_port: None, rx: VecDeque::new() }
                }
                (AF_INET | AF_INET6, SOCK_STREAM) => {
                    let ep = h.endpoints.len();
                    h.endpoints.push(StreamEndpoint { rx: VecDeque::new(), closed: false, peer_id: None });
                    VirtSockKind::TcpStream { endpoint_id: ep, _peer_ip: vec![127, 0, 0, 1], peer_port: 0 }
                }
                (AF_UNIX, SOCK_DGRAM) => {
                    VirtSockKind::UnixDgram { bound_path: None, peer_path: None, rx: VecDeque::new() }
                }
                _ => return Err(97),
            };
            Ok(h.alloc_sock(kind))
        }
        fn net_set_reuseaddr(&mut self, _fd: i32, _enable: bool) -> Result<(), i32> {
            Ok(())
        }
        fn net_set_timeout_ms(&mut self, _fd: i32, _recv_ms: u32, _send_ms: u32) -> Result<(), i32> {
            Ok(())
        }
        fn net_set_ttl_hops(&mut self, _fd: i32, _is_v6: bool, _ttl: i32) -> Result<(), i32> {
            Ok(())
        }
        fn net_bind_v4(&mut self, fd: i32, addr: SockAddrIn4) -> Result<u16, i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let port = if addr.port == 0 { h.alloc_port() } else { addr.port };
            let sock = h.socks.get_mut(&fd).ok_or(9)?;
            match &mut sock.kind {
                VirtSockKind::Udp { bound_port, .. } => *bound_port = Some(port),
                VirtSockKind::TcpStream { peer_port, .. } => *peer_port = port,
                _ => return Err(22),
            }
            Ok(port)
        }
        fn net_bind_v6(&mut self, fd: i32, addr: SockAddrIn6) -> Result<u16, i32> {
            self.net_bind_v4(fd, SockAddrIn4 { ip: [0, 0, 0, 0], port: addr.port })
        }
        fn net_bind_unix(&mut self, fd: i32, path: &[u8]) -> Result<(), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let sock = h.socks.get_mut(&fd).ok_or(9)?;
            if let VirtSockKind::UnixDgram { bound_path, .. } = &mut sock.kind {
                *bound_path = Some(path.to_vec());
                Ok(())
            } else {
                Err(22)
            }
        }
        fn net_listen(&mut self, fd: i32, _backlog: i32) -> Result<(), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let port = match h.socks.get(&fd).map(|s| &s.kind) {
                Some(VirtSockKind::TcpStream { peer_port, .. }) => *peer_port,
                _ => return Err(22),
            };
            h.socks.insert(fd, VirtSock {
                kind: VirtSockKind::TcpListener { bound_port: port, backlog: VecDeque::new() },
                closed: false,
            });
            Ok(())
        }
        fn net_accept(&mut self, fd: i32, timeout_ms: u32) -> Result<(i32, Vec<u8>, u16), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1) as u64);
            loop {
                if h.shutdown {
                    return Err(9);
                }
                if let Some(s) = h.socks.get_mut(&fd) {
                    if let VirtSockKind::TcpListener { backlog, .. } = &mut s.kind {
                        if let Some((ep, pip, pport)) = backlog.pop_front() {
                            let cfd = h.alloc_sock(VirtSockKind::TcpStream {
                                endpoint_id: ep,
                                _peer_ip: pip.clone(),
                                peer_port: pport,
                            });
                            return Ok((cfd, pip, pport));
                        }
                    } else {
                        return Err(22);
                    }
                } else {
                    return Err(9);
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(110);
                }
                let (guard, _) = self.shared.cv.wait_timeout(h, rem).unwrap();
                h = guard;
            }
        }
        fn net_connect_v4(&mut self, fd: i32, addr: SockAddrIn4, _timeout_ms: u32) -> Result<(), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let (ep_cli, ep_srv) = h.new_tcp_pair();
            let cli_port = h.alloc_port();
            let mut listener_fd: Option<i32> = None;
            for (&lfd, s) in &h.socks {
                if let VirtSockKind::TcpListener { bound_port, .. } = &s.kind {
                    if *bound_port == addr.port {
                        listener_fd = Some(lfd);
                        break;
                    }
                }
            }
            let lfd = listener_fd.ok_or(111)?;
            if let Some(ls) = h.socks.get_mut(&lfd) {
                if let VirtSockKind::TcpListener { backlog, .. } = &mut ls.kind {
                    backlog.push_back((ep_srv, vec![127, 0, 0, 1], cli_port));
                }
            }
            h.socks.insert(fd, VirtSock {
                kind: VirtSockKind::TcpStream {
                    endpoint_id: ep_cli,
                    _peer_ip: addr.ip.to_vec(),
                    peer_port: addr.port,
                },
                closed: false,
            });
            self.shared.cv.notify_all();
            Ok(())
        }
        fn net_connect_v6(&mut self, fd: i32, addr: SockAddrIn6, timeout_ms: u32) -> Result<(), i32> {
            self.net_connect_v4(fd, SockAddrIn4 { ip: [127, 0, 0, 1], port: addr.port }, timeout_ms)
        }
        fn net_sendto_v4(&mut self, fd: i32, buf: &[u8], _flags: i32, addr: SockAddrIn4) -> Result<usize, i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let src_port = match h.socks.get_mut(&fd).map(|s| &mut s.kind) {
                Some(VirtSockKind::Udp { bound_port, .. }) => {
                    if bound_port.is_none() {
                        let _ = bound_port;
                        let p = h.alloc_port();
                        if let Some(VirtSockKind::Udp { bound_port, .. }) = h.socks.get_mut(&fd).map(|s| &mut s.kind) {
                            *bound_port = Some(p);
                        }
                        p
                    } else {
                        bound_port.unwrap()
                    }
                }
                Some(VirtSockKind::Icmp { is_v6, rx }) => {
                    if buf.len() >= 8 && ((*is_v6 && buf[0] == 128) || (!*is_v6 && buf[0] == 8)) {
                        let mut reply = buf.to_vec();
                        reply[0] = if *is_v6 { 129 } else { 0 };
                        reply[2] = 0;
                        reply[3] = 0;
                        if !*is_v6 {
                            let c = inet_checksum(&reply);
                            reply[2..4].copy_from_slice(&c.to_be_bytes());
                        }
                        rx.push_back(DgramPacket {
                            data: reply,
                            src_ip: addr.ip.to_vec(),
                            src_port: 0,
                        });
                        self.shared.cv.notify_all();
                    }
                    return Ok(buf.len());
                }
                _ => return Err(9),
            };
            let mut delivered = false;
            for sock in h.socks.values_mut() {
                if let VirtSockKind::Udp { bound_port: Some(bp), rx } = &mut sock.kind {
                    if *bp == addr.port {
                        rx.push_back(DgramPacket {
                            data: buf.to_vec(),
                            src_ip: vec![127, 0, 0, 1],
                            src_port,
                        });
                        delivered = true;
                        break;
                    }
                }
            }
            if delivered {
                self.shared.cv.notify_all();
            }
            Ok(buf.len())
        }
        fn net_sendto_v6(&mut self, fd: i32, buf: &[u8], flags: i32, addr: SockAddrIn6) -> Result<usize, i32> {
            self.net_sendto_v4(fd, buf, flags, SockAddrIn4 { ip: [127, 0, 0, 1], port: addr.port })
        }
        fn net_recvfrom(&mut self, fd: i32, buf: &mut [u8], _flags: i32, timeout_ms: u32) -> Result<(usize, Vec<u8>, u16), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1) as u64);
            loop {
                if h.shutdown {
                    return Err(9);
                }
                if let Some(s) = h.socks.get_mut(&fd) {
                    let pkt_opt = match &mut s.kind {
                        VirtSockKind::Udp { rx, .. }
                        | VirtSockKind::UnixDgram { rx, .. }
                        | VirtSockKind::Icmp { rx, .. } => rx.pop_front(),
                        _ => return Err(88),
                    };
                    if let Some(pkt) = pkt_opt {
                        let n = pkt.data.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt.data[..n]);
                        return Ok((n, pkt.src_ip, pkt.src_port));
                    }
                } else {
                    return Err(9);
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(110);
                }
                let (guard, _) = self.shared.cv.wait_timeout(h, rem).unwrap();
                h = guard;
            }
        }
        fn net_poll_fds(&mut self, fds: &mut [(i32, i16, i16)], timeout_ms: i32) -> Result<usize, i32> {
            let mut h = self.shared.hub.lock().unwrap();
            let wait_dur = if timeout_ms < 0 {
                Duration::from_millis(2000)
            } else {
                Duration::from_millis(timeout_ms as u64)
            };
            let deadline = Instant::now() + wait_dur;
            loop {
                if h.shutdown {
                    return Err(9);
                }
                let mut ready = 0usize;
                for (fd, ev, rev) in fds.iter_mut() {
                    *rev = 0;
                    if *fd == 0 && !h.socks.contains_key(fd) {
                        if (*ev & POLLIN) != 0 {
                            if self.mock.stdin_pos < self.mock.stdin.len() {
                                *rev |= POLLIN;
                            } else {
                                *rev |= POLLHUP;
                            }
                            ready += 1;
                        }
                        continue;
                    }
                    if let Some(s) = h.socks.get(fd) {
                        let is_in = match &s.kind {
                            VirtSockKind::Udp { rx, .. }
                            | VirtSockKind::UnixDgram { rx, .. }
                            | VirtSockKind::Icmp { rx, .. } => !rx.is_empty(),
                            VirtSockKind::TcpListener { backlog, .. } => !backlog.is_empty(),
                            VirtSockKind::TcpStream { endpoint_id, .. } => {
                                let ep = &h.endpoints[*endpoint_id];
                                !ep.rx.is_empty() || ep.closed
                            }
                        };
                        if (*ev & POLLIN) != 0 && is_in {
                            *rev |= POLLIN;
                            ready += 1;
                        }
                    }
                }
                if ready > 0 || timeout_ms == 0 {
                    return Ok(ready);
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Ok(0);
                }
                let (guard, _) = self.shared.cv.wait_timeout(h, rem).unwrap();
                h = guard;
            }
        }
        fn net_shutdown(&mut self, fd: i32, _how: i32) -> Result<(), i32> {
            let mut h = self.shared.hub.lock().unwrap();
            if let Some(VirtSock { kind: VirtSockKind::TcpStream { endpoint_id, .. }, .. }) = h.socks.get(&fd) {
                if let Some(peer_id) = h.endpoints[*endpoint_id].peer_id {
                    h.endpoints[peer_id].closed = true;
                }
                self.shared.cv.notify_all();
            }
            Ok(())
        }
        fn netlink_talk(&mut self, protocol: i32, req: &[u8]) -> Result<Vec<u8>, i32> {
            self.mock.netlink_talk(protocol, req)
        }
        fn net_list_ifaces(&self) -> Result<Vec<IfaceInfo>, i32> {
            self.mock.net_list_ifaces()
        }
        fn net_configure_iface(&mut self, name: &[u8], set_flags: Option<(i16, i16)>, set_mtu: Option<i32>, set_ipv4: Option<[u8; 4]>, set_netmask: Option<[u8; 4]>) -> Result<(), i32> {
            self.mock.net_configure_iface(name, set_flags, set_mtu, set_ipv4, set_netmask)
        }
    }

    fn alloc_ephemeral_port(shared: &SharedHub) -> u16 {
        let mut h = shared.hub.lock().unwrap();
        h.alloc_port()
    }

    #[test]
    fn test_ifconfig_list_configure_and_proc_net_dev() {
        let shared = SharedHub::new();
        let mut sys = LoopbackSys::new(shared);
        sys.mock.ifaces.push(IfaceInfo {
            name: b"lo".to_vec(),
            index: 1,
            flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING,
            mtu: 65536,
            hwaddr: [0; 6],
            ipv4: Some([127, 0, 0, 1]),
            netmask: Some([255, 0, 0, 0]),
            broadcast: None,
        });
        sys.mock.ifaces.push(IfaceInfo {
            name: b"eth0".to_vec(),
            index: 2,
            flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING,
            mtu: 1500,
            hwaddr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            ipv4: Some([10, 0, 0, 2]),
            netmask: Some([255, 255, 255, 0]),
            broadcast: Some([10, 0, 0, 255]),
        });
        sys.mock.files.insert(
            b"/proc/net/dev".to_vec(),
            b"Inter-|\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  eth0: 1234 10 0 0 0 0 0 0 5678 20 0 0 0 0 0 0\n".to_vec(),
        );

        assert_eq!(run_ifconfig(b"ifconfig", &[b"-a"], &mut sys), 0);
        let out = String::from_utf8_lossy(&sys.mock.stdout);
        assert!(out.contains("eth0"), "out={out}");
        assert!(out.contains("RX packets:10"), "out={out}");
        assert!(out.contains("TX bytes:5678"), "out={out}");

        sys.mock.stdout.clear();
        assert_eq!(
            run_ifconfig(b"ifconfig", &[b"eth0", b"192.168.1.5/24", b"mtu", b"1400", b"-v"], &mut sys),
            0
        );
        let ifaces = sys.net_list_ifaces().unwrap();
        let eth0 = ifaces.iter().find(|i| i.name == b"eth0").unwrap();
        assert_eq!(eth0.mtu, 1400);
        assert_eq!(eth0.ipv4, Some([192, 168, 1, 5]));
        assert_eq!(eth0.netmask, Some([255, 255, 255, 0]));
    }

    #[test]
    fn test_tftp_and_tftpd_loopback_roundtrip() {
        let shared = SharedHub::new();
        let port = alloc_ephemeral_port(&shared);
        let port_str = format!("{port}");
        {
            let mut h = shared.hub.lock().unwrap();
            h.dirs.push(b"/srv/tftp".to_vec());
            h.files.insert(b"/srv/tftp/hello.bin".to_vec(), b"TFTP_PAYLOAD_12345".to_vec());
        }

        let srv_shared = Arc::clone(&shared);
        let port_srv = port_str.clone();
        let srv_handle = thread::spawn(move || {
            let mut srv_sys = LoopbackSys::new(srv_shared);
            run_tftpd(
                b"tftpd",
                &[b"-l", b"-c", b"-p", port_srv.as_bytes(), b"/srv/tftp"],
                &mut srv_sys,
            )
        });

        thread::sleep(Duration::from_millis(30));

        let mut cli_sys = LoopbackSys::new(Arc::clone(&shared));
        cli_sys.mock.files.insert(b"/tmp/up.bin".to_vec(), b"UPLOADED_DATA_XYZ".to_vec());
        cli_sys.mock.stdin = format!(
            "binary\nget hello.bin /tmp/dl.bin\nput /tmp/up.bin uploaded.bin\nquit\n"
        )
        .into_bytes();

        let rc = run_tftp(b"tftp", &[b"127.0.0.1", port_str.as_bytes()], &mut cli_sys);
        shared.trigger_shutdown();
        let _ = srv_handle.join();

        assert_eq!(rc, 0);
        assert_eq!(
            cli_sys.read_file(b"/tmp/dl.bin").unwrap(),
            b"TFTP_PAYLOAD_12345"
        );
        assert_eq!(
            cli_sys.read_file(b"/srv/tftp/uploaded.bin").unwrap(),
            b"UPLOADED_DATA_XYZ"
        );
        // Verify confinement rejects path traversal
        assert!(resolve_tftp_confined_path(&[b"/srv/tftp".to_vec()], b"../../etc/passwd").is_none());
    }

    #[test]
    fn test_ftp_and_ftpd_loopback_roundtrip() {
        let shared = SharedHub::new();
        let port = alloc_ephemeral_port(&shared);
        let port_str = format!("{port}");
        {
            let mut h = shared.hub.lock().unwrap();
            h.dirs.push(b"/srv/ftp".to_vec());
            h.files.insert(b"/srv/ftp/readme.txt".to_vec(), b"HELLO_FTP\n".to_vec());
            h.files.insert(
                b"/etc/passwd".to_vec(),
                b"ftp:x:14:50:FTP:/srv/ftp:/bin/false\n".to_vec(),
            );
        }

        let srv_shared = Arc::clone(&shared);
        let port_srv = port_str.clone();
        let srv_handle = thread::spawn(move || {
            let mut srv_sys = LoopbackSys::new(srv_shared);
            srv_sys.mock.uid = 14;
            srv_sys.mock.euid = 14;
            srv_sys.mock.gid = 50;
            srv_sys.mock.egid = 50;
            srv_sys.mock.cwd = b"/srv/ftp".to_vec();
            run_ftpd(b"ftpd", &[b"-D", b"-p", port_srv.as_bytes()], &mut srv_sys)
        });

        thread::sleep(Duration::from_millis(30));

        let mut cli_sys = LoopbackSys::new(Arc::clone(&shared));
        cli_sys.mock.cwd = b"/tmp".to_vec();
        cli_sys.mock.files.insert(b"/tmp/send.bin".to_vec(), b"BIN_ABC\x00\xff".to_vec());
        cli_sys.mock.stdin = b"user anonymous pass\npwd\nls\nbinary\nget readme.txt /tmp/got.txt\nput /tmp/send.bin remote.bin\nquit\n".to_vec();

        let rc = run_ftp(b"ftp", &[b"-n", b"-p", b"-v", b"127.0.0.1", port_str.as_bytes()], &mut cli_sys);
        shared.trigger_shutdown();
        let _ = srv_handle.join();

        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&cli_sys.mock.stdout);
        assert!(out.contains("230 "), "out={out}");
        assert!(out.contains("readme.txt"), "out={out}");
        assert_eq!(cli_sys.read_file(b"/tmp/got.txt").unwrap(), b"HELLO_FTP\n");
        assert_eq!(cli_sys.read_file(b"/srv/ftp/remote.bin").unwrap(), b"BIN_ABC\x00\xff");
    }

    #[test]
    fn test_rexec_and_rexecd_loopback_roundtrip() {
        let shared = SharedHub::new();
        let port = alloc_ephemeral_port(&shared);
        let port_str = format!("{port}");

        let srv_shared = Arc::clone(&shared);
        let port_srv = port_str.clone();
        let alice_hash = rustbox_core::crypt_sha::crypt_sha512(b"secret", b"testsalt1", Some(1000)).unwrap();
        let mut shadow_line = b"alice:".to_vec();
        shadow_line.extend_from_slice(&alice_hash);
        shadow_line.extend_from_slice(b":19000:0:99999:7:::\n");
        let srv_handle = thread::spawn(move || {
            let mut srv_sys = LoopbackSys::new(srv_shared);
            srv_sys.mock.files.insert(
                b"/etc/passwd".to_vec(),
                b"alice:x:1000:1000:Alice:/home/alice:/bin/sh\n".to_vec(),
            );
            srv_sys.mock.files.insert(b"/etc/shadow".to_vec(), shadow_line);
            srv_sys.exec_handler = Some(|_file, argv, stdin_data| {
                let mut out = b"CMD=".to_vec();
                if let Some(c) = argv.get(2) {
                    out.extend_from_slice(c);
                }
                out.extend_from_slice(b";IN=");
                out.extend_from_slice(stdin_data);
                (0, out, b"ERR_STREAM".to_vec())
            });
            run_rexecd(b"rexecd", &[b"-D", b"-p", port_srv.as_bytes()], &mut srv_sys)
        });

        thread::sleep(Duration::from_millis(30));

        let mut cli_sys = LoopbackSys::new(Arc::clone(&shared));
        cli_sys.mock.stdin = b"payload".to_vec();
        let rc = run_rexec(
            b"rexec",
            &[b"-u", b"alice", b"-p", b"secret", b"-P", port_str.as_bytes(), b"127.0.0.1", b"uname", b"-a"],
            &mut cli_sys,
        );
        shared.trigger_shutdown();
        let _ = srv_handle.join();

        assert_eq!(rc, 0);
        assert_eq!(cli_sys.mock.stdout, b"CMD=uname -a;IN=payload");
        assert_eq!(cli_sys.mock.stderr, b"ERR_STREAM");
    }

    #[test]
    fn test_telnet_iac_state_machine() {
        let mut nvt = TelnetNvtState::new_client(false, Some(b"alice".to_vec()), 120, 40);
        let wire = [
            TELNET_IAC, TELNET_WILL, TELOPT_ECHO,
            TELNET_IAC, TELNET_WILL, TELOPT_SGA,
            TELNET_IAC, TELNET_DO, TELOPT_TTYPE,
            TELNET_IAC, TELNET_SB, TELOPT_TTYPE, 1, TELNET_IAC, TELNET_SE,
            TELNET_IAC, TELNET_DO, TELOPT_NAWS,
            TELNET_IAC, TELNET_DO, 99,
            b'H', b'i', TELNET_IAC, TELNET_IAC, b'!',
        ];
        let (plain, replies) = nvt.feed_wire(&wire);
        assert_eq!(plain, b"Hi\xff!");
        assert!(nvt.remote_echo);
        assert!(nvt.remote_sga);
        assert!(replies.windows(3).any(|w| w == [TELNET_IAC, TELNET_DO, TELOPT_ECHO]));
        assert!(replies.windows(3).any(|w| w == [TELNET_IAC, TELNET_WILL, TELOPT_TTYPE]));
        assert!(replies.windows(5).any(|w| w == b"xterm"));
        assert!(replies.windows(3).any(|w| w == [TELNET_IAC, TELNET_WONT, 99]));
        assert!(replies.windows(9).any(|w| w == [
            TELNET_IAC, TELNET_SB, TELOPT_NAWS, 0, 120, 0, 40, TELNET_IAC, TELNET_SE
        ]));
        assert_eq!(encode_nvt_data(b"A\xffB"), b"A\xff\xffB");
    }

    #[test]
    fn test_syslogd_and_logger_loopback_unix_and_udp() {
        let shared = SharedHub::new();
        let udp_port = alloc_ephemeral_port(&shared);
        let udp_port_str = format!("{udp_port}");

        let srv_shared = Arc::clone(&shared);
        let port_srv = udp_port_str.clone();
        let srv_handle = thread::spawn(move || {
            let mut srv_sys = LoopbackSys::new(srv_shared);
            srv_sys.mock.files.insert(
                b"/etc/syslog.conf".to_vec(),
                b"local0.notice /var/log/local0.log\n*.err /var/log/err.log\n".to_vec(),
            );
            run_syslogd(
                b"syslogd",
                &[b"-n", b"-p", b"/tmp/test_dev_log", b"-r", b"-B", port_srv.as_bytes()],
                &mut srv_sys,
            )
        });

        thread::sleep(Duration::from_millis(30));

        let mut log_sys1 = LoopbackSys::new(Arc::clone(&shared));
        assert_eq!(
            run_inetutils_logger(
                b"logger",
                &[b"-u", b"/tmp/test_dev_log", b"-p", b"local0.notice", b"-t", b"app", b"unix_hello"],
                &mut log_sys1,
            ),
            0
        );

        let mut log_sys2 = LoopbackSys::new(Arc::clone(&shared));
        let host_arg = format!("127.0.0.1:{udp_port}");
        assert_eq!(
            run_inetutils_logger(
                b"logger",
                &[b"-h", host_arg.as_bytes(), b"-p", b"daemon.err", b"-t", b"net", b"udp_boom"],
                &mut log_sys2,
            ),
            0
        );

        thread::sleep(Duration::from_millis(40));
        shared.trigger_shutdown();
        let _ = srv_handle.join();

        let l0 = log_sys1.read_file(b"/var/log/local0.log").unwrap();
        let l0_s = String::from_utf8_lossy(&l0);
        assert!(l0_s.contains("app: unix_hello"), "local0={l0_s}");

        let errl = log_sys2.read_file(b"/var/log/err.log").unwrap();
        let err_s = String::from_utf8_lossy(&errl);
        assert!(err_s.contains("net: udp_boom"), "err={err_s}");
    }

    #[test]
    fn test_ping_and_hostname_with_mocksys() {
        let shared = SharedHub::new();
        let mut sys = LoopbackSys::new(shared);
        sys.mock.utsname = Some(UtsName {
            sysname: b"Linux".to_vec(),
            nodename: b"node1".to_vec(),
            release: b"6.0".to_vec(),
            version: b"#1".to_vec(),
            machine: b"x86_64".to_vec(),
        });
        sys.mock.files.insert(
            b"/etc/hosts".to_vec(),
            b"127.0.0.1 node1.example.org node1\n".to_vec(),
        );
        assert_eq!(run_inetutils_hostname(b"hostname", &[b"-f"], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"node1.example.org\n");

        sys.mock.stdout.clear();
        assert_eq!(run_dnsdomainname_cmd(b"dnsdomainname", &[], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"example.org\n");

        sys.mock.stdout.clear();
        assert_eq!(run_ping(b"ping", &[b"-c", b"2", b"-i", b"0.01", b"127.0.0.1"], &mut sys), 0);
        let pout = String::from_utf8_lossy(&sys.mock.stdout);
        assert!(pout.contains("2 packets transmitted, 2 packets received, 0% packet loss"), "pout={pout}");
        assert!(pout.contains("round-trip min/avg/max/mdev"), "pout={pout}");
    }

    #[test]
    fn test_whois_referral_and_rcp_wire_protocol() {
        let shared = SharedHub::new();
        let port = alloc_ephemeral_port(&shared);
        let port_str = format!("{port}");

        let srv_shared = Arc::clone(&shared);
        let srv_handle = thread::spawn(move || {
            let mut s = LoopbackSys::new(srv_shared);
            let (lfd, _) = tcp_listen_v4(&mut s, [127, 0, 0, 1], port, 4).unwrap();
            // First query returns referral to same loopback server
            if let Ok((cfd, _, _)) = s.net_accept(lfd, 2000) {
                let mut r = LineSockReader::new(cfd);
                let _ = r.read_line(&mut s, 2000);
                let _ = sock_write_all(&mut s, cfd, b"refer: ref.local\n");
                let _ = s.close_fd(cfd);
            }
            // Second query returns final record
            if let Ok((cfd, _, _)) = s.net_accept(lfd, 2000) {
                let mut r = LineSockReader::new(cfd);
                let q = r.read_line(&mut s, 2000).unwrap().unwrap_or_default();
                let resp = format!("Domain Name: {}\nStatus: ACTIVE\n", String::from_utf8_lossy(&q));
                let _ = sock_write_all(&mut s, cfd, resp.as_bytes());
                let _ = s.close_fd(cfd);
            }
            let _ = s.close_fd(lfd);
        });

        thread::sleep(Duration::from_millis(20));

        let mut cli = LoopbackSys::new(Arc::clone(&shared));
        cli.mock.files.insert(
            b"/etc/hosts".to_vec(),
            b"127.0.0.1 ref.local\n".to_vec(),
        );
        let rc = run_whois(
            b"whois",
            &[b"-h", b"127.0.0.1", b"-p", port_str.as_bytes(), b"example.org"],
            &mut cli,
        );
        let _ = srv_handle.join();
        assert_eq!(rc, 0);
        let wout = String::from_utf8_lossy(&cli.mock.stdout);
        assert!(wout.contains("Domain Name: example.org"), "wout={wout}");

        // rcp -f -> rcp -t roundtrip
        let mut src_sys = LoopbackSys::new(Arc::clone(&shared));
        src_sys.mock.files.insert(b"/tmp/rcp_src.txt".to_vec(), b"RCP_CONTENT_99".to_vec());
        src_sys.mock.stdin = vec![0u8, 0u8, 0u8];
        assert_eq!(run_rcp(b"rcp", &[b"-f", b"/tmp/rcp_src.txt"], &mut src_sys), 0);
        let wire = src_sys.mock.stdout.clone();
        assert!(wire.starts_with(b"C0644 14 rcp_src.txt\nRCP_CONTENT_99\0"));

        let mut dst_sys = LoopbackSys::new(Arc::clone(&shared));
        dst_sys.mock.stdin = wire;
        assert_eq!(run_rcp(b"rcp", &[b"-t", b"/tmp/rcp_dst.txt"], &mut dst_sys), 0);
        assert_eq!(dst_sys.read_file(b"/tmp/rcp_dst.txt").unwrap(), b"RCP_CONTENT_99");
    }

    #[test]
    fn test_telnet_and_telnetd_loopback_session() {
        let shared = SharedHub::new();
        let port = alloc_ephemeral_port(&shared);
        let port_str = format!("{port}");

        let srv_shared = Arc::clone(&shared);
        let port_srv = port_str.clone();
        let alice_hash = rustbox_core::crypt_sha::crypt_sha512(b"secret", b"testsalt2", Some(1000)).unwrap();
        let mut shadow_line = b"alice:".to_vec();
        shadow_line.extend_from_slice(&alice_hash);
        shadow_line.extend_from_slice(b":19000:0:99999:7:::\n");
        let srv_handle = thread::spawn(move || {
            let mut srv_sys = LoopbackSys::new(srv_shared);
            srv_sys.mock.files.insert(
                b"/etc/passwd".to_vec(),
                b"alice:x:1000:1000:Alice:/home/alice:/bin/sh\n".to_vec(),
            );
            srv_sys.mock.files.insert(b"/etc/shadow".to_vec(), shadow_line);
            srv_sys.exec_handler = Some(|_file, argv, _| {
                let cmd = argv.get(2).copied().unwrap_or(b"");
                let mut out = b"OUT:".to_vec();
                out.extend_from_slice(cmd);
                out.push(b'\n');
                (0, out, Vec::new())
            });
            run_telnetd(b"telnetd", &[b"-h", b"-D", b"-p", port_srv.as_bytes()], &mut srv_sys)
        });

        thread::sleep(Duration::from_millis(30));

        let mut cli_sys = LoopbackSys::new(Arc::clone(&shared));
        cli_sys.mock.stdin = b"alice\nsecret\nid\nexit\n".to_vec();
        let rc = run_telnet(b"telnet", &[b"127.0.0.1", port_str.as_bytes()], &mut cli_sys);
        shared.trigger_shutdown();
        let _ = srv_handle.join();

        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&cli_sys.mock.stdout);
        assert!(out.contains("login: "), "out={out}");
        assert!(out.contains("OUT:id"), "out={out}");
    }

    #[test]
    fn test_ftp_parser_commands_upstream_suite() {
        let shared = SharedHub::new();
        let run_ftp_cmd = |args: &[&[u8]], input: &[u8]| -> String {
            let mut sys = LoopbackSys::new(Arc::clone(&shared));
            sys.mock.dirs.push(b"/tmp".to_vec());
            sys.mock.cwd = b"/".to_vec();
            sys.mock.stdin = input.to_vec();
            let rc = run_ftp(b"ftp", args, &mut sys);
            assert_eq!(rc, 0);
            String::from_utf8_lossy(&sys.mock.stdout).into_owned()
        };

        assert!(run_ftp_cmd(&[], b"cd /tmp\n").contains("Not connected."));
        let help_out = run_ftp_cmd(&[], b"help\n");
        assert!(help_out.lines().count() >= 18, "help lines={}", help_out.lines().count());
        assert!(run_ftp_cmd(&[b"-p"], b"passive\n").contains("Passive mode off."));
        assert!(run_ftp_cmd(&[b"--ipv6"], b"ipv4\n").contains("Selecting addresses: IPv4"));

        let hash_out = run_ftp_cmd(&[b"-v"], b"hash 7M\nhash 12k\n");
        assert!(hash_out.contains("7340032"), "hash_out={hash_out}");
        assert!(hash_out.contains("12288"), "hash_out={hash_out}");

        let mixed_in = b"bell\ncase\nhash\nnmap\nproxy nmap\nntrans\nproxy ntrans\nrunique\nsunique\nepsv4\nlcd /tmp\nlpwd\n";
        let mixed_out = run_ftp_cmd(&[], mixed_in);
        assert_eq!(mixed_out.lines().count(), 12, "mixed_out={mixed_out}");
        assert!(mixed_out.contains("Local directory now /tmp\n"), "mixed_out={mixed_out}");
        assert!(mixed_out.contains("Local directory is /tmp\n"), "mixed_out={mixed_out}");

        assert!(run_ftp_cmd(&[], b"nmap a B\nstatus\n").contains("Nmap: (in) a (out) B"));
        assert!(run_ftp_cmd(&[], b"nmap x\tY\nstatus\n").contains("Nmap: (in) x (out) Y"));
        assert!(run_ftp_cmd(&[], b"nmap A\nb\nstatus\n").contains("Nmap: (in) A (out) b"));
        assert!(run_ftp_cmd(&[], b"proxy nmap c D\nproxy status\n").contains("Nmap: (in) c (out) D"));
        assert!(run_ftp_cmd(&[], b"proxy\nnmap\tu\tV\nproxy status\n").contains("Nmap: (in) u (out) V"));
        assert!(run_ftp_cmd(&[], b"proxy\nnmap e\nF\nproxy status\n").contains("Nmap: (in) e (out) F"));
        assert!(run_ftp_cmd(&[], b"ntrans A\tb\nstatus\n").contains("Ntrans: (in) A (out) b"));
        assert!(run_ftp_cmd(&[], b"proxy ntrans C\td\nproxy status\n").contains("Ntrans: (in) C (out) d"));

        let mac_in = b"macdef A\n$ B\n\nmacdef B\n$ C\n\nmacdef C\n$ D\n\nmacdef D\nhash\n\n$ A\n";
        let mac_out = run_ftp_cmd(&[], mac_in);
        assert!(mac_out.contains("Hash mark printing on"), "mac_out={mac_out}");
    }

    #[test]
    fn test_inetd_conf_ipv4_ipv6_and_traceroute_raw() {
        let shared = SharedHub::new();
        let mut sys = LoopbackSys::new(Arc::clone(&shared));
        let conf = b"127.0.0.1:12347 stream tcp4 nowait root /tmp/addrpeek addrpeek addr\n\
                     ::1:12347 stream tcp6 nowait root /tmp/addrpeek addrpeek addr\n";
        let svcs = parse_inetd_conf(&mut sys, conf, 40);
        assert_eq!(svcs.len(), 2);
        assert_eq!(svcs[0].port, 12347);
        assert!(!svcs[0].is_v6);
        assert_eq!(svcs[0].bind_ip, Some(IpAddr::V4([127, 0, 0, 1])));
        assert_eq!(svcs[1].port, 12347);
        assert!(svcs[1].is_v6);
        assert_eq!(
            svcs[1].bind_ip,
            Some(IpAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))
        );

        let mut tr_sys = MockSys::default();
        assert!(open_icmp_socket_raw_first(&mut tr_sys, false).is_err());
    }

    #[test]
    fn test_ifconfig_upstream_formats_and_preflen_errors() {
        let shared = SharedHub::new();
        let make_sys = || {
            let mut sys = LoopbackSys::new(Arc::clone(&shared));
            sys.mock.ifaces.push(IfaceInfo {
                name: b"lo".to_vec(),
                index: 1,
                flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING,
                mtu: 65536,
                hwaddr: [0; 6],
                ipv4: Some([127, 0, 0, 1]),
                netmask: Some([255, 0, 0, 0]),
                broadcast: None,
            });
            sys
        };

        {
            let mut sys = make_sys();
            assert_eq!(run_ifconfig(b"ifconfig", &[b"-l"], &mut sys), 0);
            assert_eq!(sys.mock.stdout, b"lo\n");
        }

        for fmt in [
            b"gnu".as_slice(),
            b"gnu-one-entry".as_slice(),
            b"net-tools".as_slice(),
            b"osf".as_slice(),
            b"unix".as_slice(),
        ] {
            let mut sys = make_sys();
            let fmt_arg = [b"--format=", fmt].concat();
            assert_eq!(
                run_ifconfig(b"ifconfig", &[&fmt_arg, b"-i", b"lo"], &mut sys),
                0
            );
            let out = String::from_utf8_lossy(&sys.mock.stdout);
            assert!(
                out.contains("inet ") && out.contains("127.0.0.1"),
                "fmt={} out={}",
                String::from_utf8_lossy(fmt),
                out
            );
        }

        for fmt in [
            b"check".as_slice(),
            b"default".as_slice(),
            b"netstat".as_slice(),
        ] {
            let mut sys = make_sys();
            let fmt_arg = [b"--format=", fmt].concat();
            assert_eq!(
                run_ifconfig(b"ifconfig", &[&fmt_arg, b"-i", b"lo"], &mut sys),
                0
            );
            if fmt == b"check" {
                assert!(sys.mock.stdout.is_empty());
            } else {
                assert!(!sys.mock.stdout.is_empty());
            }
        }

        for args in [
            [b"--short".as_slice()].as_slice(),
            [b"--all".as_slice()].as_slice(),
            [b"lo".as_slice()].as_slice(),
        ] {
            let mut sys = make_sys();
            assert_eq!(run_ifconfig(b"ifconfig", args, &mut sys), 0);
            assert!(String::from_utf8_lossy(&sys.mock.stdout).contains("lo"));
        }

        for bad_pref in [
            b"p".as_slice(),
            b"33".as_slice(),
            b"-1".as_slice(),
            b"+3".as_slice(),
            b"1212237832782387238723823782".as_slice(),
            b"3k".as_slice(),
            b"1.2".as_slice(),
            b"".as_slice(),
            b" ".as_slice(),
        ] {
            let mut sys = make_sys();
            let addr_arg = [b"192.0.2.1/".as_slice(), bad_pref].concat();
            let rc = run_ifconfig(b"ifconfig", &[b"-i", b"lo", b"-A", &addr_arg], &mut sys);
            assert_ne!(rc, 0);
            let err = String::from_utf8_lossy(&sys.mock.stderr);
            assert!(
                err.contains("Wrong netmask length"),
                "pref={} err={}",
                String::from_utf8_lossy(bad_pref),
                err
            );
        }
    }

    #[test]
    fn test_hostname_get_set_positional_and_file() {
        let shared = SharedHub::new();
        let mut sys = LoopbackSys::new(Arc::clone(&shared));
        sys.mock.utsname = Some(UtsName {
            sysname: b"Linux".to_vec(),
            nodename: b"init-host".to_vec(),
            release: b"6.0".to_vec(),
            version: b"#1".to_vec(),
            machine: b"x86_64".to_vec(),
        });
        assert_eq!(run_inetutils_hostname(b"hostname", &[], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"init-host\n");

        sys.mock.stdout.clear();
        assert_eq!(run_inetutils_hostname(b"hostname", &[b"box-alpha"], &mut sys), 0);
        assert_eq!(run_inetutils_hostname(b"hostname", &[], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"box-alpha\n");

        sys.mock
            .files
            .insert(b"/tmp/host.txt".to_vec(), b"# comment\nbox-beta.example.org\n".to_vec());
        sys.mock.stdout.clear();
        assert_eq!(
            run_inetutils_hostname(b"hostname", &[b"-F", b"/tmp/host.txt"], &mut sys),
            0
        );
        assert_eq!(run_inetutils_hostname(b"hostname", &[b"-s"], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"box-beta\n");
    }
}
