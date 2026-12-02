// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{
    append_line, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const USAGE_VAL: i32 = 256;
const VERSION_SHORT_VAL: i32 = 257;
const NIS_VAL: i32 = 258;

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec { long: "aliases", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "domain", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "file", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
    OptSpec { long: "fqdn", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "long", short: None, arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "ip-addresses", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "short", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "yp", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
    OptSpec { long: "nis", short: None, arg_kind: OptArgKind::None, val: NIS_VAL },
    OptSpec { long: "usage", short: None, arg_kind: OptArgKind::None, val: USAGE_VAL },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: VERSION_SHORT_VAL },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [NAME]\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " OPTION\n",
            "Print or set the hostname of the current system.\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "hostname");
    out
}

fn usage_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        b" [-adfiysV] [-F FILE] [--aliases] [--domain] [--file=FILE]\n\
            [--fqdn] [--long] [--ip-addresses] [--short] [--yp] [--nis]\n\
            [--help] [--usage] [--version] [NAME]\n",
    );
    out
}

fn resolve_hosts(sys: &dyn Sys, nodename: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut fqdn = nodename.to_vec();
    let mut ips: Vec<Vec<u8>> = Vec::new();
    let mut aliases: Vec<Vec<u8>> = Vec::new();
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
                if !ips.iter().any(|existing| existing.as_slice() == ip) {
                    ips.push(ip.to_vec());
                }
                if fqdn == nodename {
                    fqdn = hosts[0].to_vec();
                }
                for &h in hosts {
                    if h != fqdn.as_slice() && !aliases.iter().any(|a| a.as_slice() == h) {
                        aliases.push(h.to_vec());
                    }
                }
            }
        }
    }
    (fqdn, ips, aliases)
}

fn parse_hostname_file(file_name: &[u8], sys: &dyn Sys) -> Result<Vec<u8>, Result<i32, ()>> {
    let data = sys.read_file(file_name).map_err(Ok)?;
    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.starts_with(b"#") {
            continue;
        }
        if let Some(tok) = line.split(|b| b.is_ascii_whitespace()).find(|t| !t.is_empty()) {
            return Ok(tok.to_vec());
        }
    }
    Err(Err(()))
}

fn read_nis_domain(sys: &dyn Sys) -> Vec<u8> {
    if let Ok(raw) = sys.read_file(b"/proc/sys/kernel/domainname") {
        let trimmed = raw.trim_ascii_end();
        let trimmed = trimmed.strip_suffix(b"\0").unwrap_or(trimmed);
        if !trimmed.is_empty() {
            return trimmed.to_vec();
        }
    }
    b"(none)".to_vec()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut opt_aliases = false;
    let mut opt_domain = false;
    let mut opt_fqdn = false;
    let mut opt_ip = false;
    let mut opt_short = false;
    let mut opt_yp = false;
    let mut get_mode = false;
    let mut file_arg: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("hostname", &["Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                VERSION_SHORT_VAL => {
                    let text = format_version("hostname", &["Jim Meyering"]);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                USAGE_VAL => {
                    let text = usage_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'a' as i32 => {
                    get_mode = true;
                    opt_aliases = true;
                }
                x if x == b'd' as i32 => {
                    get_mode = true;
                    opt_fqdn = true;
                    opt_domain = true;
                }
                x if x == b'F' as i32 => {
                    file_arg = arg;
                }
                x if x == b'f' as i32 => {
                    get_mode = true;
                    opt_fqdn = true;
                }
                x if x == b'i' as i32 => {
                    get_mode = true;
                    opt_ip = true;
                }
                x if x == b's' as i32 => {
                    get_mode = true;
                    opt_fqdn = true;
                    opt_short = true;
                }
                x if x == b'y' as i32 || val == NIS_VAL => {
                    get_mode = true;
                    opt_yp = true;
                }
                _ => {}
            },
        }
    }

    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[1], locale),
        );
        return 1;
    }

    if !get_mode && (file_arg.is_some() || !parsed.operands.is_empty()) {
        let new_name: Vec<u8> = if let Some(path) = file_arg {
            match parse_hostname_file(path, sys) {
                Ok(n) => n,
                Err(Ok(errno)) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"fopen"));
                    return 1;
                }
                Err(Err(())) => {
                    emit_stderr(sys, &format_error(program_name, None, b"Empty hostname"));
                    return 1;
                }
            }
        } else {
            parsed.operands[0].to_vec()
        };
        if new_name.is_empty() {
            emit_stderr(sys, &format_error(program_name, None, b"Empty hostname"));
            return 1;
        }
        if let Err(errno) = sys.sethostname(&new_name) {
            let mut msg = Vec::from(&b"cannot set name to "[..]);
            msg.extend_from_slice(&quote_locale(&new_name, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return 1;
        }
        return 0;
    }

    let sname = if opt_yp {
        read_nis_domain(sys)
    } else {
        match sys.uname() {
            Ok(u) => u.nodename,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), b"cannot determine hostname"),
                );
                return 1;
            }
        }
    };

    let (fqdn, ips, aliases) = resolve_hosts(sys, &sname);
    let mut out = Vec::new();
    if opt_aliases {
        if !aliases.is_empty() {
            for (idx, a) in aliases.iter().enumerate() {
                if idx > 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(a);
            }
            out.push(b'\n');
        }
    } else if opt_fqdn {
        let base = if !fqdn.is_empty() && !fqdn.starts_with(b"(") {
            fqdn.as_slice()
        } else {
            sname.as_slice()
        };
        if opt_domain {
            if let Some(dot) = base.iter().position(|&b| b == b'.') {
                append_line(&mut out, &base[dot + 1..]);
            } else {
                append_line(&mut out, b"(none)");
            }
        } else if opt_short {
            let short = base.split(|&b| b == b'.').next().unwrap_or(base);
            append_line(&mut out, short);
        } else {
            append_line(&mut out, &fqdn);
        }
    } else if opt_ip {
        if ips.is_empty() {
            append_line(&mut out, b"127.0.0.1");
        } else {
            for (idx, ip) in ips.iter().enumerate() {
                if idx > 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(ip);
            }
            out.push(b'\n');
        }
    } else {
        append_line(&mut out, &sname);
    }

    if out.is_empty() {
        return 0;
    }
    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
