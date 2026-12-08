// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx, parse_ul_u32_or_err, uuid_namespace_alias, uuid_parse, uuid_unparse_lower,
    uuid_v1_time, uuid_v3_md5, uuid_v4_random, uuid_v5_sha1, uuid_v6_time, uuid_v7_time,
};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, fill_random_checked, is_posixly_correct, write_stdout_checked,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum UuidType {
    Default,
    Time,
    Md5,
    Random,
    Sha1,
    TimeV6,
    TimeV7,
}

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec {
        long: "random",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "time",
        short: Some(b't'),
        arg_kind: OptArgKind::None,
        val: b't' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "namespace",
        short: Some(b'n'),
        arg_kind: OptArgKind::Required,
        val: b'n' as i32,
    },
    OptSpec {
        long: "name",
        short: Some(b'N'),
        arg_kind: OptArgKind::Required,
        val: b'N' as i32,
    },
    OptSpec {
        long: "md5",
        short: Some(b'm'),
        arg_kind: OptArgKind::None,
        val: b'm' as i32,
    },
    OptSpec {
        long: "count",
        short: Some(b'C'),
        arg_kind: OptArgKind::Required,
        val: b'C' as i32,
    },
    OptSpec {
        long: "sha1",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
    OptSpec {
        long: "time-v6",
        short: Some(b'6'),
        arg_kind: OptArgKind::None,
        val: b'6' as i32,
    },
    OptSpec {
        long: "time-v7",
        short: Some(b'7'),
        arg_kind: OptArgKind::None,
        val: b'7' as i32,
    },
    OptSpec {
        long: "hex",
        short: Some(b'x'),
        arg_kind: OptArgKind::None,
        val: b'x' as i32,
    },
];

fn opt_long_name(c: u8) -> &'static [u8] {
    match c {
        b'r' => b"random",
        b't' => b"time",
        b'n' => b"namespace",
        b'N' => b"name",
        b'm' => b"md5",
        b'C' => b"count",
        b's' => b"sha1",
        b'6' => b"time-v6",
        b'7' => b"time-v7",
        _ => b"",
    }
}

fn check_excl(
    program_name: &[u8],
    c: u8,
    st: &mut [u8; 4],
    sys: &mut dyn Sys,
) -> Result<(), ()> {
    const GROUPS: [&[u8]; 4] = [b"67mrst", b"Cms", b"Nrt", b"nrt"];
    for (idx, grp) in GROUPS.iter().enumerate() {
        if grp.contains(&c) {
            if st[idx] == 0 {
                st[idx] = c;
            } else if st[idx] != c {
                emit_stderr(
                    sys,
                    &format_ul_exclusive_err(
                        program_name,
                        opt_long_name(st[idx]),
                        opt_long_name(c),
                    ),
                );
                return Err(());
            }
        }
    }
    Ok(())
}

fn unhex(program_name: &[u8], value: &[u8], sys: &mut dyn Sys) -> Result<Vec<u8>, ()> {
    if value.len() % 2 != 0 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not a valid hex string"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return Err(());
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let mut i = 0usize;
    while i < value.len() {
        let nibble = |b: u8| -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            }
        };
        let (Some(hi), Some(lo)) = (nibble(value[i]), nibble(value[i + 1])) else {
            emit_stderr(sys, &format_ul_warnx(program_name, b"not a valid hex string"));
            emit_stderr(sys, &format_ul_try_help(program_name));
            return Err(());
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options]\n\nCreate a new UUID value.\n\nOptions:\n -r, --random          generate random-based uuid\n -t, --time            generate time-based uuid\n -n, --namespace <ns>  generate hash-based uuid in this namespace\n                        available namespaces: @dns @url @oid @x500\n -N, --name <name>     generate hash-based uuid from this name\n -m, --md5             generate md5 hash\n -C, --count <num>     generate more uuids in loop\n -s, --sha1            generate sha1 hash\n -6, --time-v6         generate time-based v6 uuid\n -7, --time-v7         generate time-based v7 uuid\n -x, --hex             interpret name as hex string\n\n -h, --help          display this help\n -V, --version       display version\n\nFor more details see uuidgen(1).\n",
    );
    out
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

    let mut excl_st = [0u8; 4];
    let mut do_type = UuidType::Default;
    let mut is_hex = false;
    let mut namespace: Option<&[u8]> = None;
    let mut name: Option<&[u8]> = None;
    let mut count = 1u32;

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
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => {
                let c = val as u8;
                if check_excl(program_name, c, &mut excl_st, sys).is_err() {
                    return 1;
                }
                match c {
                    b't' => do_type = UuidType::Time,
                    b'r' => do_type = UuidType::Random,
                    b'n' => namespace = arg,
                    b'N' => name = arg,
                    b'm' => do_type = UuidType::Md5,
                    b'C' => {
                        let s = arg.unwrap_or_default();
                        match parse_ul_u32_or_err(program_name, s, b"invalid count") {
                            Ok(n) => count = n,
                            Err(err) => {
                                emit_stderr(sys, &err);
                                return 1;
                            }
                        }
                    }
                    b's' => do_type = UuidType::Sha1,
                    b'x' => is_hex = true,
                    b'6' => do_type = UuidType::TimeV6,
                    b'7' => do_type = UuidType::TimeV7,
                    b'h' => {
                        let text = help_text(program_name);
                        return match write_stdout_checked(sys, program_name, &text, 1) {
                            Ok(()) => 0,
                            Err(code) => code,
                        };
                    }
                    b'V' => {
                        let text = format_ul_version(program_name);
                        return match write_stdout_checked(sys, program_name, &text, 1) {
                            Ok(()) => 0,
                            Err(code) => code,
                        };
                    }
                    _ => {}
                }
            }
        }
    }

    if namespace.is_some() {
        if name.is_none() {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"--namespace requires --name argument"),
            );
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
        if !matches!(do_type, UuidType::Md5 | UuidType::Sha1) {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"--namespace requires --md5 or --sha1"),
            );
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
    } else {
        if name.is_some() {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"--name requires --namespace argument"),
            );
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
        if matches!(do_type, UuidType::Md5 | UuidType::Sha1) {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"--md5 or --sha1 requires --namespace argument"),
            );
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
    }

    let name_bytes: Vec<u8> = match name {
        Some(raw_name) => {
            if is_hex {
                let Ok(decoded) = unhex(program_name, raw_name, sys) else {
                    return 1;
                };
                decoded
            } else {
                raw_name.to_vec()
            }
        }
        None => Vec::new(),
    };

    let mut out = Vec::with_capacity((count as usize) * 37);
    for _ in 0..count {
        let uu = match do_type {
            UuidType::Time => {
                let (secs, nsec) = sys.clock_realtime_timespec().unwrap_or((0, 0));
                let mut rnd = [0u8; 8];
                if let Err(errno) = fill_random_checked(sys, &mut rnd) {
                    emit_stderr(
                        sys,
                        &format_ul_warn(program_name, b"cannot obtain cryptographic randomness", errno),
                    );
                    return 1;
                }
                let clock_seq = u16::from_be_bytes([rnd[0], rnd[1]]);
                let mut node = [0u8; 6];
                node.copy_from_slice(&rnd[2..8]);
                uuid_v1_time(secs, nsec, clock_seq, node)
            }
            UuidType::TimeV6 => {
                let (secs, nsec) = sys.clock_realtime_timespec().unwrap_or((0, 0));
                let mut rnd = [0u8; 8];
                if let Err(errno) = fill_random_checked(sys, &mut rnd) {
                    emit_stderr(
                        sys,
                        &format_ul_warn(program_name, b"cannot obtain cryptographic randomness", errno),
                    );
                    return 1;
                }
                let clock_seq = u16::from_be_bytes([rnd[0], rnd[1]]);
                let mut node = [0u8; 6];
                node.copy_from_slice(&rnd[2..8]);
                uuid_v6_time(secs, nsec, clock_seq, node)
            }
            UuidType::TimeV7 => {
                let (secs, nsec) = sys.clock_realtime_timespec().unwrap_or((0, 0));
                let mut rand10 = [0u8; 10];
                if let Err(errno) = fill_random_checked(sys, &mut rand10) {
                    emit_stderr(
                        sys,
                        &format_ul_warn(program_name, b"cannot obtain cryptographic randomness", errno),
                    );
                    return 1;
                }
                uuid_v7_time(secs, nsec, rand10)
            }
            UuidType::Random | UuidType::Default => {
                let mut rnd = [0u8; 16];
                if let Err(errno) = fill_random_checked(sys, &mut rnd) {
                    emit_stderr(
                        sys,
                        &format_ul_warn(program_name, b"cannot obtain cryptographic randomness", errno),
                    );
                    return 1;
                }
                uuid_v4_random(rnd)
            }
            UuidType::Md5 | UuidType::Sha1 => {
                let ns_str = namespace.unwrap_or_default();
                let ns = if ns_str.starts_with(b"@") && ns_str.len() > 1 {
                    match uuid_namespace_alias(&ns_str[1..]) {
                        Some(u) => u,
                        None => {
                            let mut msg = Vec::from(&b"unknown namespace alias: '"[..]);
                            msg.extend_from_slice(ns_str);
                            msg.push(b'\'');
                            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                            emit_stderr(sys, &format_ul_try_help(program_name));
                            return 1;
                        }
                    }
                } else {
                    match uuid_parse(ns_str) {
                        Some(u) => u,
                        None => {
                            let mut msg = Vec::from(&b"invalid uuid for namespace: '"[..]);
                            msg.extend_from_slice(ns_str);
                            msg.push(b'\'');
                            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                            emit_stderr(sys, &format_ul_try_help(program_name));
                            return 1;
                        }
                    }
                };
                if do_type == UuidType::Md5 {
                    uuid_v3_md5(&ns, &name_bytes)
                } else {
                    uuid_v5_sha1(&ns, &name_bytes)
                }
            }
        };
        out.extend_from_slice(&uuid_unparse_lower(&uu));
        out.push(b'\n');
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
