// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::dns::{IpAddr, parse_ipv4, parse_ipv6};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_u64_or_err, syslog_make_pri,
    utc_parts_from_unix,
};
use rustbox_sys::{SockAddrIn4, SockAddrIn6, Sys};

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};

const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;

fn parse_syslog_port(raw: &[u8]) -> Option<u16> {
    if raw.eq_ignore_ascii_case(b"syslog") {
        return Some(514);
    }
    if raw.eq_ignore_ascii_case(b"syslog-tls") {
        return Some(6514);
    }
    let s = core::str::from_utf8(raw).ok()?;
    let p = s.parse::<u16>().ok()?;
    if p == 0 { None } else { Some(p) }
}

fn write_all_checked(sys: &mut dyn Sys, fd: i32, data: &[u8]) -> Result<(), i32> {
    sys.write_fd(fd, data)
}

const FAC_NAMES: &[(&[u8], u32)] = &[
    (b"kern", 0), (b"user", 1), (b"mail", 2), (b"daemon", 3), (b"auth", 4),
    (b"syslog", 5), (b"lpr", 6), (b"news", 7), (b"uucp", 8), (b"cron", 9),
    (b"authpriv", 10), (b"ftp", 11), (b"local0", 16), (b"local1", 17),
    (b"local2", 18), (b"local3", 19), (b"local4", 20), (b"local5", 21),
    (b"local6", 22), (b"local7", 23),
];

const PRIO_NAMES: &[(&[u8], u32)] = &[
    (b"emerg", 0), (b"panic", 0), (b"alert", 1), (b"crit", 2),
    (b"err", 3), (b"error", 3), (b"warning", 4), (b"warn", 4),
    (b"notice", 5), (b"info", 6), (b"debug", 7),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum SockErrMode {
    Auto,
    On,
    Off,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("logger");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [options] [<message>]\n\n",
            "Enter messages into the system log.\n\n",
            "Options:\n",
            " -i                       log the logger command's PID\n",
            "     --id[=<id>]          log the given <id>, or otherwise the PID\n",
            " -f, --file <file>        log the contents of this file\n",
            " -e, --skip-empty         do not log empty lines when processing files\n",
            "     --no-act             do everything except the write the log\n",
            " -p, --priority <prio>    mark given message with this priority\n",
            "     --octet-count        use rfc6587 octet counting\n",
            "     --prio-prefix        look for a prefix on every line read from stdin\n",
            " -s, --stderr             output message to standard error as well\n",
            " -S, --size <size>        maximum size for a single message\n",
            " -t, --tag <tag>          mark every line with this tag\n",
            " -n, --server <name>      write to this remote syslog server\n",
            " -P, --port <port>        use this port for UDP or TCP connection\n",
            " -T, --tcp                use TCP only\n",
            " -d, --udp                use UDP only\n",
            "     --rfc3164            use the obsolete BSD syslog protocol\n",
            "     --rfc5424[=<snip>]   use the syslog protocol (the default for remote);\n",
            "                            <snip> can be notime, or notq, and/or nohost\n",
            "     --sd-id <id>         rfc5424 structured data ID\n",
            "     --sd-param <data>    rfc5424 structured data name=value\n",
            "     --msgid <msgid>      set rfc5424 message id field\n",
            " -u, --socket <socket>    write to this Unix socket\n",
            "     --socket-errors on|off|auto\n",
            "                          print connection errors when using Unix sockets\n\n",
            " -h, --help               display this help\n",
            " -V, --version            display version\n\n",
            "For more details see logger(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn decode_code(s: &[u8], table: &[(&[u8], u32)]) -> Option<u32> {
    if let Ok(text) = core::str::from_utf8(s) {
        if let Ok(n) = text.parse::<u32>() {
            return Some(n);
        }
    }
    table
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(s))
        .map(|(_, val)| *val)
}

fn pencode(program_name: &[u8], s: &[u8]) -> Result<u32, Vec<u8>> {
    if let Some(dot) = s.iter().position(|&b| b == b'.') {
        let fac_s = &s[..dot];
        let lvl_s = &s[dot + 1..];
        let mut fac = match decode_code(fac_s, FAC_NAMES) {
            Some(f) if f <= 23 => f,
            _ => {
                let msg = format!("unknown facility name: {}", core::str::from_utf8(fac_s).unwrap_or(""));
                return Err(format_ul_warnx(program_name, msg.as_bytes()));
            }
        };
        if fac == 0 {
            fac = 1; // kern facility not permitted from userspace
        }
        let lvl = match decode_code(lvl_s, PRIO_NAMES) {
            Some(l) if l <= 7 => l,
            _ => {
                let msg = format!("unknown priority name: {}", core::str::from_utf8(lvl_s).unwrap_or(""));
                return Err(format_ul_warnx(program_name, msg.as_bytes()));
            }
        };
        Ok(syslog_make_pri(fac, lvl))
    } else if let Some(lvl) = decode_code(s, PRIO_NAMES) {
        Ok(syslog_make_pri(1, lvl))
    } else {
        let msg = format!("unknown priority name: {}", core::str::from_utf8(s).unwrap_or(""));
        Err(format_ul_warnx(program_name, msg.as_bytes()))
    }
}

fn rtrim_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.last() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn run_journald(
    program_name: &[u8],
    path_opt: Option<&[u8]>,
    no_act: bool,
    stderr_out: bool,
    sys: &mut dyn Sys,
) -> i32 {
    let data = match path_opt {
        Some(p) => match sys.read_file(p) {
            Ok(d) => d,
            Err(e) => {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(p);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                return 1;
            }
        },
        None => match read_all_stdin(sys) {
            Ok(d) => d,
            Err(e) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"stdin", e));
                return 1;
            }
        },
    };

    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut msg_idx: Option<usize> = None;
    for raw_line in data.split(|&b| b == b'\n') {
        let line = rtrim_ws(raw_line);
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix(b"MESSAGE=") {
            if let Some(idx) = msg_idx {
                entries[idx].push(b'\n');
                entries[idx].extend_from_slice(rest);
                continue;
            }
            msg_idx = Some(entries.len());
        }
        entries.push(line.to_vec());
    }

    if !no_act {
        match sys.unix_socket_connect(b"/run/systemd/journal/socket", 1) {
            Ok(fd) => {
                let mut payload = Vec::new();
                for entry in &entries {
                    if entry.contains(&b'\n') {
                        if let Some(eq) = entry.iter().position(|&b| b == b'=') {
                            payload.extend_from_slice(&entry[..eq]);
                            payload.push(b'\n');
                            let val = &entry[eq + 1..];
                            payload.extend_from_slice(&(val.len() as u64).to_le_bytes());
                            payload.extend_from_slice(val);
                            payload.push(b'\n');
                            continue;
                        }
                    }
                    payload.extend_from_slice(entry);
                    payload.push(b'\n');
                }
                let wr = sys.write_fd(fd, &payload);
                let _ = sys.close_fd(fd);
                if wr.is_err() {
                    emit_stderr(
                        sys,
                        &format_ul_warnx(program_name, b"journald entry could not be written"),
                    );
                    return 1;
                }
            }
            Err(_) => {
                emit_stderr(
                    sys,
                    &format_ul_warnx(program_name, b"journald entry could not be written"),
                );
                return 1;
            }
        }
    }

    if stderr_out {
        for entry in &entries {
            let mut line = entry.clone();
            line.push(b'\n');
            emit_stderr(sys, &line);
        }
    }
    0
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_ID: i32 = 256;
    const OPT_NO_ACT: i32 = 257;
    const OPT_OCTET: i32 = 258;
    const OPT_PRIO_PREFIX: i32 = 259;
    const OPT_RFC3164: i32 = 260;
    const OPT_RFC5424: i32 = 261;
    const OPT_SD_ID: i32 = 262;
    const OPT_SD_PARAM: i32 = 263;
    const OPT_MSGID: i32 = 264;
    const OPT_SOCK_ERR: i32 = 265;
    const OPT_JOURNALD: i32 = 266;
    const OPT_OUTPUT: i32 = 267;
    const OPT_IPV4: i32 = 268;
    const OPT_IPV6: i32 = 269;
    const OPT_HOST: i32 = 270;
    const OPT_SOURCE: i32 = 271;
    const OPT_USAGE: i32 = 272;

    let specs = [
        OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "id", short: None, arg_kind: OptArgKind::Optional, val: OPT_ID },
        OptSpec { long: "file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
        OptSpec { long: "skip-empty", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "no-act", short: None, arg_kind: OptArgKind::None, val: OPT_NO_ACT },
        OptSpec { long: "priority", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "octet-count", short: None, arg_kind: OptArgKind::None, val: OPT_OCTET },
        OptSpec { long: "prio-prefix", short: None, arg_kind: OptArgKind::None, val: OPT_PRIO_PREFIX },
        OptSpec { long: "stderr", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "size", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "tag", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "server", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "port", short: Some(b'P'), arg_kind: OptArgKind::Required, val: b'P' as i32 },
        OptSpec { long: "tcp", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
        OptSpec { long: "udp", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "rfc3164", short: None, arg_kind: OptArgKind::None, val: OPT_RFC3164 },
        OptSpec { long: "rfc5424", short: None, arg_kind: OptArgKind::Optional, val: OPT_RFC5424 },
        OptSpec { long: "sd-id", short: None, arg_kind: OptArgKind::Required, val: OPT_SD_ID },
        OptSpec { long: "sd-param", short: None, arg_kind: OptArgKind::Required, val: OPT_SD_PARAM },
        OptSpec { long: "msgid", short: None, arg_kind: OptArgKind::Required, val: OPT_MSGID },
        OptSpec { long: "socket", short: Some(b'u'), arg_kind: OptArgKind::Required, val: b'u' as i32 },
        OptSpec { long: "unix", short: None, arg_kind: OptArgKind::Required, val: b'u' as i32 },
        OptSpec { long: "socket-errors", short: None, arg_kind: OptArgKind::Required, val: OPT_SOCK_ERR },
        OptSpec { long: "journald", short: None, arg_kind: OptArgKind::Optional, val: OPT_JOURNALD },
        OptSpec { long: "output", short: None, arg_kind: OptArgKind::Required, val: OPT_OUTPUT },
        OptSpec { long: "ipv4", short: Some(b'4'), arg_kind: OptArgKind::None, val: OPT_IPV4 },
        OptSpec { long: "ipv6", short: Some(b'6'), arg_kind: OptArgKind::None, val: OPT_IPV6 },
        OptSpec { long: "host", short: None, arg_kind: OptArgKind::Required, val: OPT_HOST },
        OptSpec { long: "source", short: None, arg_kind: OptArgKind::Required, val: OPT_SOURCE },
        OptSpec { long: "usage", short: None, arg_kind: OptArgKind::None, val: OPT_USAGE },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut pri = syslog_make_pri(1, 5); // user.notice
    let mut tag: Option<Vec<u8>> = None;
    let mut pid_str: Option<Vec<u8>> = None;
    let mut file_path: Option<Vec<u8>> = None;
    let mut skip_empty = false;
    let mut no_act = false;
    let mut stderr_out = false;
    let mut socket_path: Vec<u8> = b"/dev/log".to_vec();
    let mut sock_mode: u8 = 0; // 0 = auto, 1 = dgram/udp, 2 = stream/tcp
    let mut sock_err_mode = SockErrMode::Auto;
    let mut journald: Option<Option<Vec<u8>>> = None;
    let mut _output_fmt: Option<Vec<u8>> = None;
    let mut host_family: u8 = 0; // 0 = unspec, 4 = ipv4, 6 = ipv6
    let mut remote_host: Option<Vec<u8>> = None;
    let mut remote_port: u16 = 514;
    let mut source_addr: Option<Vec<u8>> = None;
    let mut octet_count = false;
    let mut rfc5424 = false;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let msg = usage(program_name);
                return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let v = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &v, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => {
                let v = *val;
                if v == b'h' as i32 {
                    let msg = usage(program_name);
                    return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'V' as i32 {
                    let vmsg = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &vmsg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'i' as i32 {
                    pid_str = Some(format!("{}", sys.getpid()).into_bytes());
                } else if v == OPT_ID {
                    if let Some(a) = arg.as_deref() {
                        let s = a.strip_prefix(b"=").unwrap_or(a);
                        if s.is_empty() {
                            pid_str = Some(format!("{}", sys.getpid()).into_bytes());
                        } else {
                            pid_str = Some(s.to_vec());
                        }
                    } else {
                        pid_str = Some(format!("{}", sys.getpid()).into_bytes());
                    }
                } else if v == b'f' as i32 {
                    file_path = arg.map(|a| a.to_vec());
                } else if v == b'e' as i32 {
                    skip_empty = true;
                } else if v == OPT_NO_ACT {
                    no_act = true;
                } else if v == b'p' as i32 {
                    match pencode(program_name, arg.as_deref().unwrap_or(b"")) {
                        Ok(p) => pri = p,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == OPT_OCTET {
                    octet_count = true;
                } else if v == OPT_RFC5424 {
                    rfc5424 = true;
                } else if v == OPT_RFC3164 {
                    rfc5424 = false;
                } else if v == b's' as i32 {
                    stderr_out = true;
                } else if v == b'S' as i32 {
                    if let Err(m) = parse_ul_u64_or_err(program_name, arg.as_deref().unwrap_or(b""), b"failed to parse size") {
                        emit_stderr(sys, &m);
                        return 1;
                    }
                } else if v == b't' as i32 {
                    tag = arg.map(|a| a.to_vec());
                } else if v == b'n' as i32 {
                    remote_host = arg.map(|a| a.to_vec());
                } else if v == b'P' as i32 {
                    let raw_p = arg.as_deref().unwrap_or(b"");
                    match parse_syslog_port(raw_p) {
                        Some(p) => remote_port = p,
                        None => {
                            let msg = format!(
                                "invalid port '{}'",
                                core::str::from_utf8(raw_p).unwrap_or("")
                            );
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            return 1;
                        }
                    }
                } else if v == b'T' as i32 {
                    sock_mode = 2;
                } else if v == b'd' as i32 {
                    sock_mode = 1;
                } else if v == b'u' as i32 {
                    socket_path = arg.unwrap_or_default().to_vec();
                    remote_host = None;
                } else if v == OPT_SOCK_ERR {
                    let s = arg.as_deref().unwrap_or(b"");
                    sock_err_mode = match s {
                        b"on" => SockErrMode::On,
                        b"off" => SockErrMode::Off,
                        b"auto" => SockErrMode::Auto,
                        _ => {
                            let msg = format!("invalid argument: {}: --socket-errors", core::str::from_utf8(s).unwrap_or(""));
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            return 1;
                        }
                    };
                } else if v == OPT_JOURNALD {
                    journald = Some(
                        arg.as_deref()
                            .map(|a| a.strip_prefix(b"=").unwrap_or(a).to_vec()),
                    );
                } else if v == OPT_OUTPUT {
                    _output_fmt = arg.map(|a| a.to_vec());
                } else if v == OPT_IPV4 {
                    host_family = 4;
                } else if v == OPT_IPV6 {
                    host_family = 6;
                } else if v == OPT_HOST {
                    let h = arg.unwrap_or_default();
                    if h.contains(&b'/') {
                        socket_path = h.to_vec();
                        remote_host = None;
                    } else {
                        remote_host = Some(h.to_vec());
                    }
                } else if v == OPT_SOURCE {
                    source_addr = arg.map(|a| a.to_vec());
                } else if v == OPT_USAGE {
                    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
                        .unwrap_or("logger");
                    let msg = format!("Usage: {prog} [options] [<message>]\n");
                    return if write_stdout_checked(sys, program_name, msg.as_bytes(), 1).is_ok() { 0 } else { 1 };
                }
            }
        }
    }

    if let Some(jpath) = journald {
        return run_journald(program_name, jpath.as_deref(), no_act, stderr_out, sys);
    }

    let report_sock_err = match sock_err_mode {
        SockErrMode::On => true,
        SockErrMode::Off => false,
        SockErrMode::Auto => no_act || stderr_out || sys.stat(b"/run/systemd/system", true).is_ok(),
    };

    enum LogTransport {
        None,
        Unix(i32),
        Tcp(i32),
        UdpV4(i32, SockAddrIn4),
        UdpV6(i32, SockAddrIn6),
    }

    let transport = if no_act {
        LogTransport::None
    } else if let Some(ref host) = remote_host {
        // N40: Connect to the requested remote syslog collector instead of /dev/log,
        // and fail closed on resolution, bind, or connect error.
        let addrs = match crate::inetutils::resolve_host_addrs(sys, host, host_family) {
            Ok(a) if !a.is_empty() => a,
            Ok(_) => {
                let mut msg = b"failed to resolve host ".to_vec();
                msg.extend_from_slice(host);
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                return 1;
            }
            Err(e) => {
                let mut msg = b"failed to resolve host ".to_vec();
                msg.extend_from_slice(host);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                return 1;
            }
        };
        let use_tcp = sock_mode == 2;
        let sock_type = if use_tcp { SOCK_STREAM } else { SOCK_DGRAM };
        let mut connected: Option<LogTransport> = None;
        let mut last_err = 111i32; // ECONNREFUSED
        for ip in addrs {
            match ip {
                IpAddr::V4(v4) => {
                    let fd = match sys.net_socket(AF_INET, sock_type, 0) {
                        Ok(fd) => fd,
                        Err(e) => {
                            last_err = e;
                            continue;
                        }
                    };
                    if let Some(ref src) = source_addr {
                        let Some(src_v4) = parse_ipv4(src) else {
                            let _ = sys.close_fd(fd);
                            emit_stderr(
                                sys,
                                &format_ul_warnx(program_name, b"invalid IPv4 --source address"),
                            );
                            return 1;
                        };
                        if let Err(e) = sys.net_bind_v4(fd, SockAddrIn4 { ip: src_v4, port: 0 }) {
                            let _ = sys.close_fd(fd);
                            emit_stderr(
                                sys,
                                &format_ul_warn(program_name, b"failed to bind --source", e),
                            );
                            return 1;
                        }
                    }
                    let dst = SockAddrIn4 {
                        ip: v4,
                        port: remote_port,
                    };
                    if use_tcp {
                        match sys.net_connect_v4(fd, dst, 5000) {
                            Ok(()) => {
                                connected = Some(LogTransport::Tcp(fd));
                                break;
                            }
                            Err(e) => {
                                last_err = e;
                                let _ = sys.close_fd(fd);
                            }
                        }
                    } else {
                        connected = Some(LogTransport::UdpV4(fd, dst));
                        break;
                    }
                }
                IpAddr::V6(v6) => {
                    let fd = match sys.net_socket(AF_INET6, sock_type, 0) {
                        Ok(fd) => fd,
                        Err(e) => {
                            last_err = e;
                            continue;
                        }
                    };
                    if let Some(ref src) = source_addr {
                        let Some(src_v6) = parse_ipv6(src) else {
                            let _ = sys.close_fd(fd);
                            emit_stderr(
                                sys,
                                &format_ul_warnx(program_name, b"invalid IPv6 --source address"),
                            );
                            return 1;
                        };
                        if let Err(e) = sys.net_bind_v6(
                            fd,
                            SockAddrIn6 {
                                ip: src_v6,
                                port: 0,
                                flowinfo: 0,
                                scope_id: 0,
                            },
                        ) {
                            let _ = sys.close_fd(fd);
                            emit_stderr(
                                sys,
                                &format_ul_warn(program_name, b"failed to bind --source", e),
                            );
                            return 1;
                        }
                    }
                    let dst = SockAddrIn6 {
                        ip: v6,
                        port: remote_port,
                        flowinfo: 0,
                        scope_id: 0,
                    };
                    if use_tcp {
                        match sys.net_connect_v6(fd, dst, 5000) {
                            Ok(()) => {
                                connected = Some(LogTransport::Tcp(fd));
                                break;
                            }
                            Err(e) => {
                                last_err = e;
                                let _ = sys.close_fd(fd);
                            }
                        }
                    } else {
                        connected = Some(LogTransport::UdpV6(fd, dst));
                        break;
                    }
                }
            }
        }
        match connected {
            Some(t) => t,
            None => {
                let mut msg = b"failed to connect to ".to_vec();
                msg.extend_from_slice(host);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, last_err));
                return 1;
            }
        }
    } else {
        match sys.unix_socket_connect(&socket_path, sock_mode) {
            Ok(fd) => LogTransport::Unix(fd),
            Err(e) => {
                if report_sock_err {
                    let mut msg = b"socket ".to_vec();
                    msg.extend_from_slice(&socket_path);
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    return 1;
                }
                LogTransport::None
            }
        }
    };

    let close_transport = |sys: &mut dyn Sys, t: &LogTransport| -> Result<(), i32> {
        match *t {
            LogTransport::None => Ok(()),
            LogTransport::Unix(fd)
            | LogTransport::Tcp(fd)
            | LogTransport::UdpV4(fd, _)
            | LogTransport::UdpV6(fd, _) => sys.close_fd(fd),
        }
    };

    let effective_tag = tag.unwrap_or_else(|| {
        sys.env_var(b"USER")
            .unwrap_or_else(|| rustbox_core::diag::short_program_name(program_name).to_vec())
    });

    let mut lines: Vec<Vec<u8>> = Vec::new();
    if !parsed.operands.is_empty() {
        let mut msg = Vec::new();
        for (idx, op) in parsed.operands.iter().enumerate() {
            if idx > 0 {
                msg.push(b' ');
            }
            msg.extend_from_slice(op);
        }
        lines.push(msg);
    } else {
        let data = match file_path {
            Some(ref p) if p.as_slice() != b"-" => match sys.read_file(p) {
                Ok(d) => d,
                Err(e) => {
                    emit_stderr(sys, &format_ul_warn(program_name, p, e));
                    let _ = close_transport(sys, &transport);
                    return 1;
                }
            },
            _ => match read_all_stdin(sys) {
                Ok(d) => d,
                Err(e) => {
                    emit_stderr(sys, &format_ul_warn(program_name, b"stdin", e));
                    let _ = close_transport(sys, &transport);
                    return 1;
                }
            },
        };
        let body = data.strip_suffix(b"\n").unwrap_or(&data);
        for line in body.split(|&b| b == b'\n') {
            if skip_empty && line.is_empty() {
                continue;
            }
            lines.push(line.to_vec());
        }
    }

    let now = sys.clock_realtime_sec().unwrap_or(0);
    let (yr, mo, dy, hr, mn, sc, _wday) = utc_parts_from_unix(now);
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mon_name = MONTHS[(mo.saturating_sub(1) as usize).min(11)];
    let hostname = sys
        .uname()
        .map(|u| u.nodename)
        .unwrap_or_else(|_| b"localhost".to_vec());

    let mut send_failed = false;
    for line in &lines {
        let mut pkt = if rfc5424 {
            let pid_part = pid_str
                .as_deref()
                .and_then(|p| core::str::from_utf8(p).ok())
                .unwrap_or("-");
            let mut p = format!(
                "<{pri}>1 {yr:04}-{mo:02}-{dy:02}T{hr:02}:{mn:02}:{sc:02}Z "
            )
            .into_bytes();
            p.extend_from_slice(&hostname);
            p.push(b' ');
            p.extend_from_slice(&effective_tag);
            p.push(b' ');
            p.extend_from_slice(pid_part.as_bytes());
            p.extend_from_slice(b" - - ");
            p.extend_from_slice(line);
            p
        } else {
            let mut p = format!("<{pri}>{mon_name} {dy:2} {hr:02}:{mn:02}:{sc:02} ").into_bytes();
            if remote_host.is_some() {
                p.extend_from_slice(&hostname);
                p.push(b' ');
            }
            p.extend_from_slice(&effective_tag);
            if let Some(ref ps) = pid_str {
                p.push(b'[');
                p.extend_from_slice(ps);
                p.push(b']');
            }
            p.extend_from_slice(b": ");
            p.extend_from_slice(line);
            p
        };

        if stderr_out {
            let mut serr = pkt.clone();
            serr.push(b'\n');
            emit_stderr(sys, &serr);
        }
        if !no_act {
            let send_res = match transport {
                LogTransport::None => Ok(()),
                LogTransport::Unix(fd) => write_all_checked(sys, fd, &pkt),
                LogTransport::Tcp(fd) => {
                    if octet_count {
                        let mut framed = format!("{} ", pkt.len()).into_bytes();
                        framed.extend_from_slice(&pkt);
                        write_all_checked(sys, fd, &framed)
                    } else {
                        pkt.push(b'\n');
                        write_all_checked(sys, fd, &pkt)
                    }
                }
                LogTransport::UdpV4(fd, dst) => sys
                    .net_sendto_v4(fd, &pkt, 0, dst)
                    .and_then(|n| if n == pkt.len() { Ok(()) } else { Err(5) }),
                LogTransport::UdpV6(fd, dst) => sys
                    .net_sendto_v6(fd, &pkt, 0, dst)
                    .and_then(|n| if n == pkt.len() { Ok(()) } else { Err(5) }),
            };
            if let Err(e) = send_res {
                emit_stderr(sys, &format_ul_warn(program_name, b"send failed", e));
                send_failed = true;
                break;
            }
        }
    }

    if let Err(e) = close_transport(sys, &transport) {
        emit_stderr(sys, &format_ul_warn(program_name, b"close failed", e));
        return 1;
    }
    if send_failed { 1 } else { 0 }
}
