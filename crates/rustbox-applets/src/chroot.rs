// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_exec_status,
    append_try_help, format_error, format_missing_operand, format_quoteaf, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::passwd::{
    lookup_group_by_name, lookup_passwd_by_name, lookup_passwd_by_uid,
    user_groups_from_etc_group,
};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const EXIT_CANCELED: i32 = 125;
const EXIT_CANNOT_INVOKE: i32 = 126;
const EXIT_ENOENT: i32 = 127;

const OPT_GROUPS: i32 = 256;
const OPT_USERSPEC: i32 = 257;
const OPT_SKIP_CHDIR: i32 = 258;

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "groups", short: None, arg_kind: OptArgKind::Required, val: OPT_GROUPS },
    OptSpec { long: "userspec", short: None, arg_kind: OptArgKind::Required, val: OPT_USERSPEC },
    OptSpec { long: "skip-chdir", short: None, arg_kind: OptArgKind::None, val: OPT_SKIP_CHDIR },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... NEWROOT [COMMAND [ARG]...]\n",
            "Run COMMAND with root directory set to NEWROOT.\n\n",
            "      --groups=G_LIST\n",
            "         specify supplementary groups as g1,g2,..,gN\n",
            "      --userspec=USER:GROUP\n",
            "         specify user and group (ID or name) to use\n",
            "      --skip-chdir\n",
            "         do not change working directory to '/'\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        b"\nIf no command is given, run '\"$SHELL\" -i' (default: '/bin/sh -i').\n",
    );
    append_exec_status(&mut out, "chroot");
    append_ancillary_info(&mut out, "chroot");
    out
}

fn canonicalize_is_root(path: &[u8], sys: &dyn Sys) -> bool {
    let mut cur = if path.starts_with(b"/") {
        path.to_vec()
    } else if let Ok(mut cwd) = sys.getcwd() {
        cwd.push(b'/');
        cwd.extend_from_slice(path);
        cwd
    } else {
        return false;
    };

    for _ in 0..40 {
        let mut stack: Vec<Vec<u8>> = Vec::new();
        let mut symlink_hit = false;
        let parts: Vec<&[u8]> = cur.split(|&b| b == b'/').filter(|p| !p.is_empty()).collect();
        let mut idx = 0usize;
        while idx < parts.len() {
            let part = parts[idx];
            if part == b"." {
                idx += 1;
                continue;
            }
            if part == b".." {
                stack.pop();
                idx += 1;
                continue;
            }
            stack.push(part.to_vec());
            let mut probe = Vec::from(&b"/"[..]);
            for (k, seg) in stack.iter().enumerate() {
                if k > 0 {
                    probe.push(b'/');
                }
                probe.extend_from_slice(seg);
            }
            if let Ok(target) = sys.readlink(&probe) {
                let mut rebuilt = if target.starts_with(b"/") {
                    target
                } else {
                    stack.pop();
                    let mut base = Vec::new();
                    for seg in &stack {
                        base.push(b'/');
                        base.extend_from_slice(seg);
                    }
                    base.push(b'/');
                    base.extend_from_slice(&target);
                    base
                };
                for rem in &parts[idx + 1..] {
                    rebuilt.push(b'/');
                    rebuilt.extend_from_slice(rem);
                }
                cur = rebuilt;
                symlink_hit = true;
                break;
            }
            idx += 1;
        }
        if !symlink_hit {
            return stack.is_empty();
        }
    }
    false
}

fn parse_u32_strict(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0u32;
    for &b in s {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

fn resolve_userspec(
    spec: &[u8],
    passwd_bytes: &[u8],
    group_bytes: &[u8],
) -> Result<(Option<u32>, Option<u32>, Option<Vec<u8>>), &'static [u8]> {
    let trimmed = spec.strip_suffix(b":").unwrap_or(spec);
    if trimmed.is_empty() {
        return Ok((None, None, None));
    }
    let (user_part, group_part) = match trimmed.iter().position(|&b| b == b':') {
        Some(p) => (&trimmed[..p], Some(&trimmed[p + 1..])),
        None => (trimmed, None),
    };

    let (uid, pw_gid, pw_name) = if user_part.is_empty() {
        (None, None, None)
    } else if let Some(num_part) = user_part.strip_prefix(b"+") {
        let Some(u) = parse_u32_strict(num_part) else {
            return Err(b"invalid user");
        };
        (Some(u), None, None)
    } else if let Some(rec) = lookup_passwd_by_name(passwd_bytes, user_part) {
        (Some(rec.uid), Some(rec.gid), Some(rec.name.to_vec()))
    } else if let Some(u) = parse_u32_strict(user_part) {
        if let Some(rec) = lookup_passwd_by_uid(passwd_bytes, u) {
            (Some(u), Some(rec.gid), Some(rec.name.to_vec()))
        } else {
            (Some(u), None, None)
        }
    } else {
        return Err(b"invalid user");
    };

    let gid = match group_part {
        None | Some(b"") => pw_gid,
        Some(gp) => {
            if let Some(num_part) = gp.strip_prefix(b"+") {
                let Some(g) = parse_u32_strict(num_part) else {
                    return Err(b"invalid group");
                };
                Some(g)
            } else if let Some(g) = lookup_group_by_name(group_bytes, gp) {
                Some(g)
            } else if let Some(g) = parse_u32_strict(gp) {
                Some(g)
            } else {
                return Err(b"invalid group");
            }
        }
    };
    Ok((uid, gid, pw_name))
}

fn parse_additional_groups(
    groups_str: &[u8],
    group_bytes: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    show_errors: bool,
    sys: &mut dyn Sys,
) -> Option<Vec<u32>> {
    let mut gids = Vec::new();
    let mut ok = true;
    for raw in groups_str.split(|&b| b == b',') {
        if raw.is_empty() {
            continue;
        }
        let mut trimmed = raw;
        while let Some(&b) = trimmed.first() {
            if b.is_ascii_whitespace() {
                trimmed = &trimmed[1..];
            } else {
                break;
            }
        }
        let found = if let Some(num_part) = trimmed.strip_prefix(b"+") {
            parse_u32_strict(num_part)
        } else if let Some(g) = parse_u32_strict(trimmed) {
            lookup_group_by_name(group_bytes, trimmed).or(Some(g))
        } else {
            lookup_group_by_name(group_bytes, raw)
        };
        match found {
            Some(g) => gids.push(g),
            None => {
                ok = false;
                if show_errors {
                    let mut msg = Vec::from(&b"invalid group "[..]);
                    msg.extend_from_slice(&quote_locale(raw, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                } else {
                    return None;
                }
            }
        }
    }
    if ok && gids.is_empty() {
        if show_errors {
            let mut msg = Vec::from(&b"invalid group list "[..]);
            msg.extend_from_slice(&quote_locale(groups_str, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
        }
        return None;
    }
    if ok { Some(gids) } else { None }
}

fn fill_uid_primary_group(
    uid: Option<u32>,
    gid: &mut Option<u32>,
    username: &mut Option<Vec<u8>>,
    groups_arg: Option<&[u8]>,
    passwd_bytes: &[u8],
) -> Result<(), u32> {
    if let Some(u) = uid {
        if groups_arg.is_none() || gid.is_none() {
            if let Some(rec) = lookup_passwd_by_uid(passwd_bytes, u) {
                if gid.is_none() {
                    *gid = Some(rec.gid);
                }
                *username = Some(rec.name.to_vec());
            } else if gid.is_none() {
                return Err(u);
            }
        }
    }
    Ok(())
}

fn resolve_supplemental_groups(
    groups_arg: Option<&[u8]>,
    gid: Option<u32>,
    username: Option<&[u8]>,
    group_bytes: &[u8],
    prev_gids: Option<Vec<u32>>,
    show_errors: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Option<Vec<u32>>, ()> {
    if let Some(gs) = groups_arg {
        if gs.is_empty() {
            return Ok(Some(Vec::new()));
        }
        return match parse_additional_groups(
            gs,
            group_bytes,
            program_name,
            locale,
            show_errors && prev_gids.is_none(),
            sys,
        ) {
            Some(gids) => Ok(Some(gids)),
            None if prev_gids.is_some() => Ok(prev_gids),
            None => Err(()),
        };
    }
    if let (Some(g), Some(uname)) = (gid, username) {
        let in_gids = user_groups_from_etc_group(group_bytes, uname, g);
        if !in_gids.is_empty() {
            return Ok(Some(in_gids));
        }
    }
    Ok(prev_gids)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        true,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return EXIT_CANCELED;
        }
    };

    let mut userspec: Option<&[u8]> = None;
    let mut groups_arg: Option<&[u8]> = None;
    let mut skip_chdir = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, arg } if val == OPT_USERSPEC => {
                let raw = arg.unwrap_or_default();
                userspec = Some(raw.strip_suffix(b":").unwrap_or(raw));
            }
            OptEvent::Option { val, arg } if val == OPT_GROUPS => groups_arg = arg,
            OptEvent::Option { val, .. } if val == OPT_SKIP_CHDIR => skip_chdir = true,
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("chroot", &["Roland McGrath"]);
                return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return EXIT_CANCELED;
    }

    let newroot = parsed.operands[0];
    let is_oldroot = canonicalize_is_root(newroot, sys);
    if !is_oldroot && skip_chdir {
        let mut msg = Vec::from(&b"option --skip-chdir only permitted if NEWROOT is old "[..]);
        msg.extend_from_slice(&format_quoteaf(b"/", locale));
        let mut out = format_error(program_name, None, &msg);
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return EXIT_CANCELED;
    }

    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut username: Option<Vec<u8>> = None;
    let mut out_gids: Option<Vec<u32>> = None;

    if !is_oldroot {
        let pw = sys.read_file(b"/etc/passwd").unwrap_or_default();
        let gr = sys.read_file(b"/etc/group").unwrap_or_default();
        if let Some(us) = userspec {
            if let Ok((u, g, uname)) = resolve_userspec(us, &pw, &gr) {
                uid = u;
                gid = g;
                username = uname;
            }
        }
        let _ = fill_uid_primary_group(uid, &mut gid, &mut username, groups_arg, &pw);
        if let Ok(gids) = resolve_supplemental_groups(
            groups_arg,
            gid,
            username.as_deref(),
            &gr,
            None,
            false,
            program_name,
            locale,
            sys,
        ) {
            out_gids = gids;
        }
    }

    if let Err(errno) = sys.chroot_dir(newroot) {
        let mut msg = Vec::from(&b"cannot change root directory to "[..]);
        msg.extend_from_slice(&format_quoteaf(newroot, locale));
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return EXIT_CANCELED;
    }

    if !skip_chdir {
        if let Err(errno) = sys.chdir(b"/") {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"cannot chdir to root directory"),
            );
            return EXIT_CANCELED;
        }
    }

    let pw_in = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let gr_in = sys.read_file(b"/etc/group").unwrap_or_default();

    if let Some(us) = userspec {
        if let Err(err_label) = resolve_userspec(us, &pw_in, &gr_in).map(|(u, g, uname)| {
            uid = u;
            gid = g;
            username = uname;
        }) {
            emit_stderr(sys, &format_error(program_name, None, err_label));
            return EXIT_CANCELED;
        }
    }
    if let Err(u) = fill_uid_primary_group(uid, &mut gid, &mut username, groups_arg, &pw_in) {
        let msg = format!("no group specified for unknown uid: {u}");
        emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
        return EXIT_CANCELED;
    }

    let Ok(final_gids) = resolve_supplemental_groups(
        groups_arg,
        gid,
        username.as_deref(),
        &gr_in,
        out_gids,
        true,
        program_name,
        locale,
        sys,
    ) else {
        return EXIT_CANCELED;
    };

    if uid.is_some() || groups_arg.is_some() {
        let gids_slice = final_gids.as_deref().unwrap_or(&[]);
        if let Err(errno) = sys.setgroups(gids_slice) {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"failed to set supplemental groups"),
            );
            return EXIT_CANCELED;
        }
    }
    if let Some(g) = gid {
        if let Err(errno) = sys.setgid(g) {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"failed to set group-ID"),
            );
            return EXIT_CANCELED;
        }
    }
    if let Some(u) = uid {
        if let Err(errno) = sys.setuid(u) {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"failed to set user-ID"),
            );
            return EXIT_CANCELED;
        }
    }

    let shell_env;
    let cmd_argv: Vec<&[u8]> = if parsed.operands.len() == 1 {
        shell_env = sys.env_var(b"SHELL").unwrap_or_else(|| b"/bin/sh".to_vec());
        alloc::vec![shell_env.as_slice(), b"-i".as_slice()]
    } else {
        parsed.operands[1..].to_vec()
    };

    if sys.take_stderr_error() {
        return EXIT_CANCELED;
    }
    let errno = sys.execvp(cmd_argv[0], &cmd_argv);
    let exit_status = if errno == 2 {
        EXIT_ENOENT
    } else {
        EXIT_CANNOT_INVOKE
    };
    let mut msg = Vec::from(&b"failed to run command "[..]);
    msg.extend_from_slice(&quote_locale(cmd_argv[0], locale));
    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
    exit_status
}

#[cfg(test)]
mod tests {
    use super::{fill_uid_primary_group, resolve_supplemental_groups, resolve_userspec};
    use rustbox_core::locale::LocaleKind;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn empty_groups_clears_supplemental_groups() {
        let mut sys = MockSys::default();
        let pw = b"alice:x:1001:1002:Alice:/home/alice:/bin/sh\n";
        let gr = b"alice:x:1002:\nextra:x:1003:alice\n";
        let (uid, mut gid, mut uname) = resolve_userspec(b"+1001", pw, gr).unwrap();
        assert_eq!((uid, gid), (Some(1001), None));
        fill_uid_primary_group(uid, &mut gid, &mut uname, Some(b""), pw).unwrap();
        assert_eq!(gid, Some(1002));
        let gids = resolve_supplemental_groups(
            Some(b""),
            gid,
            uname.as_deref(),
            gr,
            None,
            true,
            b"chroot",
            LocaleKind::Utf8,
            &mut sys,
        )
        .unwrap();
        assert_eq!(gids, Some(alloc::vec![]));
        let default_gids = resolve_supplemental_groups(
            None,
            gid,
            uname.as_deref(),
            gr,
            None,
            true,
            b"chroot",
            LocaleKind::Utf8,
            &mut sys,
        )
        .unwrap();
        assert_eq!(default_gids, Some(alloc::vec![1002, 1003]));
    }
}
