// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::mode::{mode_adjust, mode_compile};
use rustbox_core::passwd::{lookup_group_by_name, lookup_passwd_by_name};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::Sys;

use crate::common::{
    BACKUP_SUFFIX_NOTE, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};
use crate::copy_common::{
    BackupType, check_missing_operands, copy_reg_bytes, create_dir_parents, make_backup,
    resolve_backup_suffix, resolve_backup_type, target_path_for,
};

const BACKUP_VAL: i32 = 256;
const DEBUG_VAL: i32 = 257;
const STRIP_PROG_VAL: i32 = 258;
const PRESERVE_CTX_VAL: i32 = 259;
const CONTEXT_VAL: i32 = 260;

const SPECS: [OptSpec<'static>; 21] = [
    OptSpec { long: "backup", short: None, arg_kind: OptArgKind::Optional, val: BACKUP_VAL },
    OptSpec { long: "", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "compare", short: Some(b'C'), arg_kind: OptArgKind::None, val: b'C' as i32 },
    OptSpec { long: "directory", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "group", short: Some(b'g'), arg_kind: OptArgKind::Required, val: b'g' as i32 },
    OptSpec { long: "mode", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
    OptSpec { long: "owner", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "preserve-timestamps", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "strip", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "strip-program", short: None, arg_kind: OptArgKind::Required, val: STRIP_PROG_VAL },
    OptSpec { long: "suffix", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "target-directory", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "no-target-directory", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "preserve-context", short: None, arg_kind: OptArgKind::None, val: PRESERVE_CTX_VAL },
    OptSpec { long: "context", short: None, arg_kind: OptArgKind::Optional, val: CONTEXT_VAL },
    OptSpec { long: "", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "help", short: None, arg_kind: OptArgKind::None, val: -2 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [-T] SOURCE DEST\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... SOURCE... DIRECTORY\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... -t DIRECTORY SOURCE...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... -d DIRECTORY...\n",
            "\nThis install program copies files (often just compiled) into destination\n",
            "locations you choose.  If you want to download and install a ready-to-use\n",
            "package on a GNU/Linux system, you should instead be using a package manager\n",
            "like yum(1) or apt-get(1).\n\n",
            "In the first three forms, copy SOURCE to DEST or multiple SOURCE(s) to\n",
            "the existing DIRECTORY, while setting permission modes and owner/group.\n",
            "In the 4th form, create all components of the given DIRECTORY(ies).\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "      --backup[=CONTROL]\n",
            "         make a backup of each existing destination file\n",
            "  -b\n",
            "         like --backup but does not accept an argument\n",
            "  -c\n",
            "         (ignored)\n",
            "  -C, --compare\n",
            "         compare content of source and destination files,\n",
            "         and if no change to content, ownership, and permissions,\n",
            "         do not modify the destination at all\n",
            "  -d, --directory\n",
            "         treat all arguments as directory names;\n",
            "         create all components of the specified directories\n",
            "  -D\n",
            "         create all leading components of DEST except the last,\n",
            "         or all components of --target-directory,\n",
            "         then copy SOURCE to DEST\n",
            "      --debug\n",
            "         explain how a file is copied.  Implies -v\n",
            "  -g, --group=GROUP\n",
            "         set group ownership, instead of process' current group\n",
            "  -m, --mode=MODE\n",
            "         set permission mode (as in chmod), instead of rwxr-xr-x\n",
            "  -o, --owner=OWNER\n",
            "         set ownership (super-user only)\n",
            "  -p, --preserve-timestamps\n",
            "         apply access/modification times of SOURCE files\n",
            "         to corresponding destination files\n",
            "  -s, --strip\n",
            "         strip symbol tables\n",
            "      --strip-program=PROGRAM\n",
            "         program used to strip binaries\n",
            "  -S, --suffix=SUFFIX\n",
            "         override the usual backup suffix\n",
            "  -t, --target-directory=DIRECTORY\n",
            "         copy all SOURCE arguments into DIRECTORY\n",
            "  -T, --no-target-directory\n",
            "         treat DEST as a normal file\n",
            "  -v, --verbose\n",
            "         print the name of each created file or directory\n",
            "      --preserve-context\n",
            "         preserve SELinux security context\n",
            "  -Z\n",
            "         set SELinux security context of destination file\n",
            "         and each created directory, to default type\n",
            "      --context[=CTX]\n",
            "         like -Z, or if CTX is specified then set the\n",
            "         SELinux or SMACK security context to CTX\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(BACKUP_SUFFIX_NOTE);
    append_ancillary_info(&mut out, "install");
    out
}

fn parse_u32_id(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0u32;
    for &b in raw {
        v = v.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(v)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS[..SPECS.len() - 1],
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

    let mut make_backups = false;
    let mut backup_arg: Option<&[u8]> = None;
    let mut suffix_arg: Option<&[u8]> = None;
    let mut compare_files = false;
    let mut dir_arg = false;
    let mut create_leading = false;
    let mut group_spec: Option<&[u8]> = None;
    let mut owner_spec: Option<&[u8]> = None;
    let mut mode_spec: Option<&[u8]> = None;
    let mut preserve_timestamps = false;
    let mut target_directory: Option<&[u8]> = None;
    let mut no_target_directory = false;
    let mut verbose = false;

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
                let text = format_version("install", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                BACKUP_VAL => {
                    make_backups = true;
                    if let Some(a) = arg {
                        backup_arg = Some(a);
                    }
                }
                x if x == b'b' as i32 => make_backups = true,
                x if x == b'c' as i32 => {}
                x if x == b'C' as i32 => compare_files = true,
                x if x == b'd' as i32 => dir_arg = true,
                x if x == b'D' as i32 => create_leading = true,
                DEBUG_VAL => verbose = true,
                x if x == b'g' as i32 => group_spec = arg,
                x if x == b'm' as i32 => mode_spec = arg,
                x if x == b'o' as i32 => owner_spec = arg,
                x if x == b'p' as i32 => preserve_timestamps = true,
                x if x == b's' as i32 | STRIP_PROG_VAL => {}
                x if x == b'S' as i32 => {
                    make_backups = true;
                    suffix_arg = arg;
                }
                x if x == b't' as i32 => {
                    if target_directory.is_some() {
                        emit_stderr(sys, &format_error(program_name, None, b"multiple target directories specified"));
                        return 1;
                    }
                    target_directory = arg;
                }
                x if x == b'T' as i32 => no_target_directory = true,
                x if x == b'v' as i32 => verbose = true,
                _ => {}
            },
        }
    }

    let mode = if let Some(ms) = mode_spec {
        let Some(changes) = mode_compile(ms) else {
            let mut msg = Vec::from(&b"invalid mode "[..]);
            msg.extend_from_slice(&quote_locale(ms, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        };
        mode_adjust(0, false, 0, &changes) & 0o7777
    } else {
        0o755
    };

    let owner_uid = if let Some(ospec) = owner_spec {
        let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();
        if let Some(u) = lookup_passwd_by_name(&passwd, ospec)
            .map(|e| e.uid)
            .or_else(|| parse_u32_id(ospec))
        {
            Some(u)
        } else {
            let mut msg = Vec::from(&b"invalid user "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(ospec, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        }
    } else {
        None
    };

    let group_gid = if let Some(gspec) = group_spec {
        let group_db = sys.read_file(b"/etc/group").unwrap_or_default();
        if let Some(g) = lookup_group_by_name(&group_db, gspec).or_else(|| parse_u32_id(gspec)) {
            Some(g)
        } else {
            let mut msg = Vec::from(&b"invalid group "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(gspec, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        }
    } else {
        None
    };

    let mut backup_type = BackupType::None;
    let mut backup_suffix = Vec::new();
    if make_backups {
        match resolve_backup_type(backup_arg, program_name, locale, sys) {
            Ok(bt) => backup_type = bt,
            Err(()) => return 1,
        }
        backup_suffix = resolve_backup_suffix(suffix_arg, sys);
    }

    let umask = sys.get_umask();
    let mut verbose_out = Vec::new();
    let mut ok = true;

    if dir_arg {
        if parsed.operands.is_empty() {
            let mut out = format_error(program_name, None, b"missing file operand");
            rustbox_core::diag::append_try_help(&mut out, program_name);
            emit_stderr(sys, &out);
            return 1;
        }
        for &dir in &parsed.operands {
            if let Err(errno) = create_dir_parents(dir, umask, sys) {
                let mut msg = Vec::from(&b"cannot create directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dir, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
            let _ = sys.chmod_path(dir, mode);
            if owner_uid.is_some() || group_gid.is_some() {
                let _ = sys.chown_path(dir, owner_uid, group_gid, true);
            }
            if verbose {
                verbose_out.extend_from_slice(program_name);
                verbose_out.extend_from_slice(b": creating directory ");
                verbose_out.extend_from_slice(&quote_shell_escape_always(dir, locale));
                verbose_out.push(b'\n');
            }
        }
        if !verbose_out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
                return code;
            }
        }
        return i32::from(!ok);
    }

    if create_leading {
        if let Some(tdir) = target_directory {
            let _ = create_dir_parents(tdir, umask, sys);
        }
    }

    let (dst_is_dir, dst_arg) = match check_missing_operands(
        &parsed.operands,
        target_directory,
        no_target_directory,
        program_name,
        locale,
        sys,
    ) {
        Ok(x) => x,
        Err(()) => return 1,
    };

    let srcs: &[&[u8]] = if target_directory.is_some() {
        &parsed.operands
    } else {
        &parsed.operands[..parsed.operands.len() - 1]
    };

    for &src in srcs {
        let src_st = match sys.stat(src, true) {
            Ok(st) => st,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot stat "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(src, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
        };
        if (src_st.mode & 0o170000) == 0o040000 {
            let mut msg = Vec::from(&b"omitting directory "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(src, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            ok = false;
            continue;
        }
        let dst_path = target_path_for(src, &dst_arg, dst_is_dir, false);
        if create_leading && !dst_is_dir {
            if let Some(pos) = dst_path.iter().rposition(|&b| b == b'/') {
                if pos > 0 {
                    if let Err(errno) = create_dir_parents(&dst_path[..pos], umask, sys) {
                        let mut msg = Vec::from(&b"cannot create directory "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(&dst_path[..pos], locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        ok = false;
                        continue;
                    }
                }
            }
        }
        if compare_files {
            if let Ok(dst_st) = sys.stat(&dst_path, false) {
                let want_uid = owner_uid.unwrap_or_else(|| sys.getuid());
                let want_gid = group_gid.unwrap_or_else(|| sys.getgid());
                if (dst_st.mode & 0o170000) == 0o100000
                    && (dst_st.mode & 0o7777) == mode
                    && dst_st.uid == want_uid
                    && dst_st.gid == want_gid
                    && dst_st.size == src_st.size
                    && sys.read_file(src).ok() == sys.read_file(&dst_path).ok()
                {
                    continue;
                }
            }
        }
        let mut bkp_note = None;
        if sys.stat(&dst_path, false).is_ok() {
            if backup_type != BackupType::None {
                match make_backup(&dst_path, backup_type, &backup_suffix, program_name, locale, sys) {
                    Ok(b) => bkp_note = b,
                    Err(()) => {
                        ok = false;
                        continue;
                    }
                }
            } else {
                let _ = sys.unlink(&dst_path);
            }
        }
        if copy_reg_bytes(src, &dst_path, mode, false, false, program_name, locale, sys).is_err() {
            ok = false;
            continue;
        }
        let _ = sys.chmod_path(&dst_path, mode);
        if owner_uid.is_some() || group_gid.is_some() {
            if let Err(errno) = sys.chown_path(&dst_path, owner_uid, group_gid, true) {
                let mut msg = Vec::from(&b"cannot change ownership of "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
        }
        if preserve_timestamps {
            let _ = sys.utimensat_path(
                None,
                Some(&dst_path),
                Some([(src_st.atime_sec, src_st.atime_nsec), (src_st.mtime_sec, src_st.mtime_nsec)]),
                false,
            );
        }
        if verbose {
            verbose_out.extend_from_slice(&quote_shell_escape_always(src, locale));
            verbose_out.extend_from_slice(b" -> ");
            verbose_out.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
            if let Some(bkp) = bkp_note {
                verbose_out.extend_from_slice(b" (backup: ");
                verbose_out.extend_from_slice(&quote_shell_escape_always(&bkp, locale));
                verbose_out.push(b')');
            }
            verbose_out.push(b'\n');
        }
    }

    if !verbose_out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
