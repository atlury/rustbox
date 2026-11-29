// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, parse_getopt_long};
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_passwd_by_name, user_groups_from_etc_group,
};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [USERNAME]...\n",
            "Print group memberships for each USERNAME or, if no USERNAME is specified, for\n",
            "the current process (which may differ if the groups database has changed).\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "groups");
    out
}

fn append_group(
    gid: u32,
    group_db: &[u8],
    program_name: &[u8],
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
) -> bool {
    if let Some(name) = lookup_group_by_gid(group_db, gid) {
        out.extend_from_slice(name);
        true
    } else {
        let msg = format!("cannot find name for group ID {gid}");
        emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
        out.extend_from_slice(format!("{gid}").as_bytes());
        false
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &[],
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

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("groups", &["David MacKenzie", "James Youngman"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    let group_db = sys.read_file(b"/etc/group").unwrap_or_default();
    let mut out = Vec::new();
    let mut ok = true;

    if parsed.operands.is_empty() {
        let rgid = sys.getgid();
        let egid = sys.getegid();
        if !append_group(rgid, &group_db, program_name, sys, &mut out) {
            ok = false;
        }
        if egid != rgid {
            out.push(b' ');
            if !append_group(egid, &group_db, program_name, sys, &mut out) {
                ok = false;
            }
        }
        match sys.getgroups() {
            Ok(supps) => {
                for gid in supps {
                    if gid != rgid && gid != egid {
                        out.push(b' ');
                        if !append_group(gid, &group_db, program_name, sys, &mut out) {
                            ok = false;
                        }
                    }
                }
            }
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        Some(errno),
                        b"failed to get groups for the current process",
                    ),
                );
                ok = false;
            }
        }
        out.push(b'\n');
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    } else {
        let passwd_db = sys.read_file(b"/etc/passwd").unwrap_or_default();
        for &user in &parsed.operands {
            let Some(rec) = lookup_passwd_by_name(&passwd_db, user) else {
                let mut msg = quote_locale(user, locale);
                msg.extend_from_slice(b": no such user");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
                continue;
            };
            let gids = user_groups_from_etc_group(&group_db, user, rec.gid);
            let mut line = Vec::new();
            line.extend_from_slice(user);
            line.extend_from_slice(b" : ");
            for (idx, &gid) in gids.iter().enumerate() {
                if idx > 0 {
                    line.push(b' ');
                }
                if !append_group(gid, &group_db, program_name, sys, &mut line) {
                    ok = false;
                }
            }
            line.push(b'\n');
            if let Err(code) = write_stdout_checked(sys, program_name, &line, 1) {
                return code;
            }
        }
    }

    if ok { 0 } else { 1 }
}
