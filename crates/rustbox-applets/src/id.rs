// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_passwd_by_name, lookup_passwd_by_uid, user_groups_from_etc_group,
};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec { long: "", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "context", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "group", short: Some(b'g'), arg_kind: OptArgKind::None, val: b'g' as i32 },
    OptSpec { long: "groups", short: Some(b'G'), arg_kind: OptArgKind::None, val: b'G' as i32 },
    OptSpec { long: "name", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "real", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "user", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [USER]...\n",
            "Print user and group information for each specified USER,\n",
            "or (when USER omitted) for the current process.\n\n",
            "  -a\n",
            "         ignore, for compatibility with other versions\n",
            "  -Z, --context\n",
            "         print only the security context of the process\n",
            "  -g, --group\n",
            "         print only the effective group ID\n",
            "  -G, --groups\n",
            "         print all group IDs\n",
            "  -n, --name\n",
            "         print a name instead of a number, for -u, -g, -G\n",
            "  -r, --real\n",
            "         print the real ID instead of the effective ID, with -u, -g, -G\n",
            "  -u, --user\n",
            "         print only the effective user ID\n",
            "  -z, --zero\n",
            "         delimit entries with NUL characters, not whitespace;\n",
            "         not permitted in default format\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(b"\nWithout any OPTION, print some useful set of identified information.\n");
    append_ancillary_info(&mut out, "id");
    out
}

fn push_uid(out: &mut Vec<u8>, uid: u32, use_name: bool, passwd_db: &[u8]) {
    if use_name {
        if let Some(rec) = lookup_passwd_by_uid(passwd_db, uid) {
            out.extend_from_slice(rec.name);
            return;
        }
    }
    out.extend_from_slice(format!("{uid}").as_bytes());
}

fn push_gid(out: &mut Vec<u8>, gid: u32, use_name: bool, group_db: &[u8]) {
    if use_name {
        if let Some(name) = lookup_group_by_gid(group_db, gid) {
            out.extend_from_slice(name);
            return;
        }
    }
    out.extend_from_slice(format!("{gid}").as_bytes());
}

fn parse_id_spec<'a>(
    spec: &[u8],
    passwd_db: &'a [u8],
) -> Option<rustbox_core::passwd::PasswdRecord<'a>> {
    if spec.is_empty() {
        return None;
    }
    if let Some(rest) = spec.strip_prefix(b"+") {
        if rest.is_empty() || !rest.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let uid = core::str::from_utf8(rest).ok()?.parse::<u32>().ok()?;
        return lookup_passwd_by_uid(passwd_db, uid);
    }
    if let Some(rec) = lookup_passwd_by_name(passwd_db, spec) {
        return Some(rec);
    }
    if spec.iter().all(|b| b.is_ascii_digit()) {
        let uid = core::str::from_utf8(spec).ok()?.parse::<u32>().ok()?;
        return lookup_passwd_by_uid(passwd_db, uid);
    }
    None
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

    let mut just_user = false;
    let mut just_group = false;
    let mut just_group_list = false;
    let mut use_name = false;
    let mut use_real = false;
    let mut opt_zero = false;
    let mut just_context = false;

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
                let text = format_version("id", &["Arnold Robbins", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'a' as i32 => {}
                x if x == b'Z' as i32 => just_context = true,
                x if x == b'g' as i32 => just_group = true,
                x if x == b'G' as i32 => just_group_list = true,
                x if x == b'n' as i32 => use_name = true,
                x if x == b'r' as i32 => use_real = true,
                x if x == b'u' as i32 => just_user = true,
                x if x == b'z' as i32 => opt_zero = true,
                _ => {}
            },
        }
    }

    if just_context {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"--context (-Z) works only on an SELinux-enabled kernel",
            ),
        );
        return 1;
    }

    if usize::from(just_user) + usize::from(just_group) + usize::from(just_group_list) > 1 {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"cannot print \"only\" of more than one choice"),
        );
        return 1;
    }

    let default_fmt = !just_user && !just_group && !just_group_list;
    if default_fmt && opt_zero {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"option --zero not permitted in default format"),
        );
        return 1;
    }
    if default_fmt && (use_real || use_name) {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"cannot print only names or real IDs in default format"),
        );
        return 1;
    }

    let passwd_db = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let group_db = sys.read_file(b"/etc/group").unwrap_or_default();

    let mut out = Vec::new();
    let mut ok = true;
    let sep = if opt_zero { b'\0' } else { b' ' };
    let eol = if opt_zero { b'\0' } else { b'\n' };
    let multiple_users = parsed.operands.len() > 1;

    let users: Vec<Option<&[u8]>> = if parsed.operands.is_empty() {
        alloc::vec![None]
    } else {
        parsed.operands.iter().map(|&u| Some(u)).collect()
    };

    for user_opt in users {
        let (ruid, euid, rgid, egid, supps): (u32, u32, u32, u32, Vec<u32>) =
            if let Some(uname) = user_opt {
                let Some(rec) = parse_id_spec(uname, &passwd_db) else {
                    let mut msg = quote_locale(uname, locale);
                    msg.extend_from_slice(b": no such user");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                    continue;
                };
                let gids = user_groups_from_etc_group(&group_db, rec.name, rec.gid);
                (rec.uid, rec.uid, rec.gid, rec.gid, gids)
            } else {
                let ruid = sys.getuid();
                let euid = sys.geteuid();
                let rgid = sys.getgid();
                let egid = sys.getegid();
                let mut gids = sys.getgroups().unwrap_or_default();
                if gids.is_empty() {
                    gids.push(egid);
                }
                (ruid, euid, rgid, egid, gids)
            };

        if just_user {
            push_uid(&mut out, if use_real { ruid } else { euid }, use_name, &passwd_db);
            out.push(eol);
        } else if just_group {
            push_gid(&mut out, if use_real { rgid } else { egid }, use_name, &group_db);
            out.push(eol);
        } else if just_group_list {
            let mut listed = alloc::vec![rgid];
            if egid != rgid {
                listed.push(egid);
            }
            for g in supps {
                if !listed.contains(&g) {
                    listed.push(g);
                }
            }
            for (idx, &g) in listed.iter().enumerate() {
                if idx > 0 {
                    out.push(sep);
                }
                push_gid(&mut out, g, use_name, &group_db);
            }
            if opt_zero && multiple_users {
                out.push(b'\0');
                out.push(b'\0');
            } else {
                out.push(eol);
            }
        } else {
            out.extend_from_slice(format!("uid={ruid}").as_bytes());
            if let Some(rec) = lookup_passwd_by_uid(&passwd_db, ruid) {
                out.push(b'(');
                out.extend_from_slice(rec.name);
                out.push(b')');
            }
            out.extend_from_slice(format!(" gid={rgid}").as_bytes());
            if let Some(gname) = lookup_group_by_gid(&group_db, rgid) {
                out.push(b'(');
                out.extend_from_slice(gname);
                out.push(b')');
            }
            if euid != ruid {
                out.extend_from_slice(format!(" euid={euid}").as_bytes());
                if let Some(rec) = lookup_passwd_by_uid(&passwd_db, euid) {
                    out.push(b'(');
                    out.extend_from_slice(rec.name);
                    out.push(b')');
                }
            }
            if egid != rgid {
                out.extend_from_slice(format!(" egid={egid}").as_bytes());
                if let Some(gname) = lookup_group_by_gid(&group_db, egid) {
                    out.push(b'(');
                    out.extend_from_slice(gname);
                    out.push(b')');
                }
            }
            let mut listed = alloc::vec![rgid];
            if egid != rgid {
                listed.push(egid);
            }
            for g in supps {
                if !listed.contains(&g) {
                    listed.push(g);
                }
            }
            out.extend_from_slice(b" groups=");
            for (idx, &g) in listed.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(format!("{g}").as_bytes());
                if let Some(gname) = lookup_group_by_gid(&group_db, g) {
                    out.push(b'(');
                    out.extend_from_slice(gname);
                    out.push(b')');
                }
            }
            out.push(b'\n');
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
