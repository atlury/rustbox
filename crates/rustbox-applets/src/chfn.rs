// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{chfn_restrict_bit, format_ul_version};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const OPT_OFFICE: i32 = 256;

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec { long: "full-name", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "room", short: Some(b'r'), arg_kind: OptArgKind::Required, val: b'r' as i32 },
    OptSpec { long: "office", short: None, arg_kind: OptArgKind::Required, val: OPT_OFFICE },
    OptSpec { long: "work-phone", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "office-phone", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
    OptSpec { long: "home-phone", short: Some(b'h'), arg_kind: OptArgKind::Required, val: b'h' as i32 },
    OptSpec { long: "other", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "root", short: Some(b'R'), arg_kind: OptArgKind::Required, val: b'R' as i32 },
    OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [<username>|<UID>]\n\nChange your finger information.\n\nOptions:\n -f, --full-name <full-name>  real name\n -o, --office <office>        office number\n -p, --office-phone <phone>   office phone number\n -h, --home-phone <phone>     home phone number\n\n -u, --help                   display this help\n -V, --version                display version\n\nFor more details see chfn(1).\n"
    )
    .into_bytes()
}

fn read_chfn_restrict_mask(sys: &dyn Sys) -> u32 {
    if sys.getuid() == 0 && sys.geteuid() == 0 {
        return 0x0f;
    }
    let Ok(data) = sys.read_file(b"/etc/login.defs") else {
        return 0;
    };
    for raw_line in data.split(|&b| b == b'\n') {
        let mut line = raw_line;
        if let Some(hash) = line.iter().position(|&b| b == b'#') {
            line = &line[..hash];
        }
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        let key_end = line
            .iter()
            .position(|b| b.is_ascii_whitespace() || *b == b'=')
            .unwrap_or(line.len());
        if &line[..key_end] != b"CHFN_RESTRICT" {
            continue;
        }
        let mut rest = line[key_end..].trim_ascii_start();
        if let Some(after_eq) = rest.strip_prefix(b"=") {
            rest = after_eq.trim_ascii_start();
        }
        let val = rest
            .strip_prefix(b"\"")
            .and_then(|s| s.strip_suffix(b"\""))
            .unwrap_or(rest);
        if val == b"yes" {
            return 2 | 4 | 8;
        }
        if val == b"no" {
            return 1 | 2 | 4 | 8;
        }
        let mut mask = 0u32;
        for &b in val {
            mask |= chfn_restrict_bit(b);
        }
        return mask;
    }
    0
}

fn valid_gecos_field(prog: &[u8], val: &[u8], sys: &mut dyn Sys) -> bool {
    if val.len() > 256 {
        let _ = emit_stderr(
            sys,
            format!("{}: field is too long\n", String::from_utf8_lossy(prog)).as_bytes(),
        );
        return false;
    }
    if val.iter().any(|&b| matches!(b, b':' | b'\n' | b',' | b'=')) {
        let _ = emit_stderr(
            sys,
            format!("{}: ',' ':' '=' and newline are not allowed\n", String::from_utf8_lossy(prog))
                .as_bytes(),
        );
        return false;
    }
    true
}

fn valid_other_field(prog: &[u8], val: &[u8], sys: &mut dyn Sys) -> bool {
    if val.len() > 80 {
        let _ = emit_stderr(
            sys,
            format!("{}: fields too long\n", String::from_utf8_lossy(prog)).as_bytes(),
        );
        return false;
    }
    if val
        .iter()
        .any(|&b| b == b':' || b == b'\n' || b < 0x20 || b == 0x7f)
    {
        let _ = emit_stderr(
            sys,
            format!(
                "{}: '{}' contains illegal characters\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(val)
            )
            .as_bytes(),
        );
        return false;
    }
    true
}

fn apply_chroot(prog: &[u8], root_dir: &[u8], sys: &mut dyn Sys) -> Result<(), i32> {
    if sys.getuid() != 0 {
        let msg = format!("{}: Permission denied.\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return Err(1);
    }
    if !root_dir.starts_with(b"/") {
        let msg = format!(
            "{}: invalid chroot path '{}', only absolute paths are supported.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(root_dir)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return Err(3);
    }
    if sys.stat(root_dir, true).is_err() {
        let msg = format!(
            "{}: cannot access chroot directory {}\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(root_dir)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return Err(3);
    }
    if sys.chroot_dir(root_dir).is_err() {
        let msg = format!(
            "{}: unable to chroot to directory {}\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(root_dir)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return Err(3);
    }
    if sys.chdir(b"/").is_err() {
        let msg = format!(
            "{}: cannot chdir in chroot directory {}\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(root_dir)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return Err(3);
    }
    Ok(())
}

struct PasswdEntry {
    name: Vec<u8>,
    uid: u32,
    gecos: Vec<u8>,
    raw_fields: Vec<Vec<u8>>,
}

fn parse_passwd(data: &[u8]) -> Vec<PasswdEntry> {
    let mut entries = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let fields: Vec<Vec<u8>> = line.split(|&b| b == b':').map(|s| s.to_vec()).collect();
        if fields.len() < 7 {
            continue;
        }
        let Ok(uid_s) = core::str::from_utf8(&fields[2]) else {
            continue;
        };
        let Ok(uid) = uid_s.parse::<u32>() else {
            continue;
        };
        entries.push(PasswdEntry {
            name: fields[0].clone(),
            uid,
            gecos: fields[4].clone(),
            raw_fields: fields,
        });
    }
    entries
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);

    // Early help/version pass matching util-linux chfn behavior before login.defs checks.
    for a in args {
        if *a == b"--help" || *a == b"-u" {
            let help = format_help(prog);
            return emit_out(sys, prog, &help);
        }
        if *a == b"--version" || *a == b"-V" || *a == b"-v" {
            let ver = format_ul_version(prog);
            return emit_out(sys, prog, &ver);
        }
        if *a == b"--" {
            break;
        }
    }

    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut root_dir: Option<&[u8]> = None;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 117, .. } => {
                let help = format_help(prog);
                return emit_out(sys, prog, &help);
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let ver = format_ul_version(prog);
                return emit_out(sys, prog, &ver);
            }
            OptEvent::Option { val, arg } if val == b'R' as i32 => {
                if root_dir.is_some() {
                    let msg = format!(
                        "{}: multiple --root options\n",
                        String::from_utf8_lossy(prog)
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 3;
                }
                root_dir = Some(arg.unwrap_or(b""));
            }
            _ => {}
        }
    }

    if let Some(dir) = root_dir {
        if let Err(rc) = apply_chroot(prog, dir, sys) {
            return rc;
        }
    }

    let allow_mask = read_chfn_restrict_mask(sys);
    let mut full_name: Option<Vec<u8>> = None;
    let mut office: Option<Vec<u8>> = None;
    let mut office_phone: Option<Vec<u8>> = None;
    let mut home_phone: Option<Vec<u8>> = None;
    let mut other: Option<Vec<u8>> = None;
    let mut any_field = false;

    for ev in parsed.events {
        if let OptEvent::Option { val, arg } = ev {
            let val_bytes = arg.unwrap_or(b"");
            match val {
                x if x == b'f' as i32 => {
                    if (allow_mask & 1) == 0 {
                        let msg = format!(
                            "{}: login.defs forbids setting Name\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    if !valid_gecos_field(prog, val_bytes, sys) {
                        return 1;
                    }
                    full_name = Some(val_bytes.to_vec());
                    any_field = true;
                }
                x if x == b'r' as i32 || x == OPT_OFFICE => {
                    if (allow_mask & 2) == 0 {
                        let msg = format!(
                            "{}: login.defs forbids setting Office\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    if !valid_gecos_field(prog, val_bytes, sys) {
                        return 1;
                    }
                    office = Some(val_bytes.to_vec());
                    any_field = true;
                }
                x if x == b'w' as i32 || x == b'p' as i32 => {
                    if (allow_mask & 4) == 0 {
                        let msg = format!(
                            "{}: login.defs forbids setting Office Phone\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    if !valid_gecos_field(prog, val_bytes, sys) {
                        return 1;
                    }
                    office_phone = Some(val_bytes.to_vec());
                    any_field = true;
                }
                x if x == b'h' as i32 => {
                    if (allow_mask & 8) == 0 {
                        let msg = format!(
                            "{}: login.defs forbids setting Home Phone\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    if !valid_gecos_field(prog, val_bytes, sys) {
                        return 1;
                    }
                    home_phone = Some(val_bytes.to_vec());
                    any_field = true;
                }
                x if x == b'o' as i32 => {
                    if sys.getuid() != 0 {
                        let msg = format!(
                            "{}: Permission denied.\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    if !valid_other_field(prog, val_bytes, sys) {
                        return 1;
                    }
                    other = Some(val_bytes.to_vec());
                    any_field = true;
                }
                _ => {}
            }
        }
    }

    if parsed.operands.len() > 1 {
        let msg = format!("{}: too many arguments\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let passwd_data = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let mut entries = parse_passwd(&passwd_data);

    let target_idx = if let Some(user_arg) = parsed.operands.first() {
        let by_name = entries.iter().position(|e| e.name.as_slice() == *user_arg);
        let idx = if let Some(i) = by_name {
            Some(i)
        } else if let Ok(s) = core::str::from_utf8(user_arg) {
            if let Ok(uid) = s.parse::<u32>() {
                entries.iter().position(|e| e.uid == uid)
            } else {
                None
            }
        } else {
            None
        };
        let Some(i) = idx else {
            let msg = format!(
                "{}: user \"{}\" does not exist.\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(user_arg)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        i
    } else {
        let uid = sys.getuid();
        let Some(i) = entries.iter().position(|e| e.uid == uid) else {
            let msg = format!("{}: you do not exist.\n", String::from_utf8_lossy(prog));
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        i
    };

    if sys.getuid() != 0 && sys.getuid() != entries[target_idx].uid {
        let msg = format!("{}: Permission denied.\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    if !any_field {
        return 0;
    }

    if sys.getuid() != 0 {
        if crate::shadow::authenticate_local_user(sys, None, &entries[target_idx].name, b"Password: ")
            .is_err()
        {
            let msg = format!("{}: PAM: Authentication failure\n", String::from_utf8_lossy(prog));
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
    }

    let mut gecos_parts: Vec<Vec<u8>> = entries[target_idx]
        .gecos
        .splitn(5, |&b| b == b',')
        .map(|s| s.to_vec())
        .collect();
    while gecos_parts.len() < 5 {
        gecos_parts.push(Vec::new());
    }
    if let Some(v) = full_name {
        gecos_parts[0] = v;
    }
    if let Some(v) = office {
        gecos_parts[1] = v;
    }
    if let Some(v) = office_phone {
        gecos_parts[2] = v;
    }
    if let Some(v) = home_phone {
        gecos_parts[3] = v;
    }
    if let Some(v) = other {
        gecos_parts[4] = v;
    }
    while gecos_parts.len() > 1 && gecos_parts.last().is_some_and(|p| p.is_empty()) {
        gecos_parts.pop();
    }
    let mut new_gecos = Vec::new();
    for (i, part) in gecos_parts.iter().enumerate() {
        if i > 0 {
            new_gecos.push(b',');
        }
        new_gecos.extend_from_slice(part);
    }

    let name_msg = format!(
        "Changing finger information for {}.\n",
        String::from_utf8_lossy(&entries[target_idx].name)
    );
    if emit_out(sys, prog, name_msg.as_bytes()) != 0 {
        return 1;
    }

    entries[target_idx].raw_fields[4] = new_gecos;
    let mut out_passwd = Vec::new();
    for e in &entries {
        for (idx, fld) in e.raw_fields.iter().enumerate() {
            if idx > 0 {
                out_passwd.push(b':');
            }
            out_passwd.extend_from_slice(fld);
        }
        out_passwd.push(b'\n');
    }

    if !crate::shadow::write_file_atomic_safe(sys, b"/etc/passwd", &out_passwd, 0o644) {
        let msg = format!(
            "{}: Permission denied.\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }
    let _ = emit_out(sys, prog, b"Finger information changed.\n");
    0
}
