// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{mode_adjust, mode_compile};
use rustbox_core::passwd::{lookup_group_by_name, lookup_passwd_by_name};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_sys::{Sys, TimeoutOutcome};

use crate::common::{
    BACKUP_SUFFIX_NOTE, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};
use crate::copy_common::{
    BackupType, check_missing_operands, check_not_just_created, copy_reg_bytes, make_backup,
    record_just_created, resolve_backup_suffix, resolve_backup_type, strip_trailing_slashes_slice,
    target_path_for,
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
    let s = raw.strip_prefix(b"+").unwrap_or(raw);
    if s.is_empty() {
        return None;
    }
    let (radix, digits) = if let Some(rest) = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")) {
        (16u32, rest)
    } else if s.starts_with(b"0") && s.len() > 1 {
        (8u32, &s[1..])
    } else {
        (10u32, s)
    };
    if digits.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' if radix == 16 => u32::from(b - b'a') + 10,
            b'A'..=b'F' if radix == 16 => u32::from(b - b'A') + 10,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        v = v.checked_mul(radix)?.checked_add(d)?;
    }
    Some(v)
}

fn files_have_identical_content(src: &[u8], dst: &[u8], sys: &mut dyn Sys) -> bool {
    let sfd = match sys.open_file_read(src) {
        Ok(fd) => fd,
        Err(38) => {
            return match (sys.read_file(src), sys.read_file(dst)) {
                (Ok(a), Ok(b)) => a == b,
                _ => false,
            };
        }
        Err(_) => return false,
    };
    let dfd = match sys.open_file_read(dst) {
        Ok(fd) => fd,
        Err(38) => {
            let _ = sys.close_fd(sfd);
            return match (sys.read_file(src), sys.read_file(dst)) {
                (Ok(a), Ok(b)) => a == b,
                _ => false,
            };
        }
        Err(_) => {
            let _ = sys.close_fd(sfd);
            return false;
        }
    };
    let mut sbuf = [0u8; 8192];
    let mut dbuf = [0u8; 8192];
    let mut soff = 0usize;
    let mut slen = 0usize;
    let mut doff = 0usize;
    let mut dlen = 0usize;
    let mut s_eof = false;
    let mut d_eof = false;
    let same = loop {
        if soff == slen && !s_eof {
            match sys.read_fd(sfd, &mut sbuf) {
                Ok(0) => s_eof = true,
                Ok(n) => {
                    soff = 0;
                    slen = n;
                }
                Err(_) => break false,
            }
        }
        if doff == dlen && !d_eof {
            match sys.read_fd(dfd, &mut dbuf) {
                Ok(0) => d_eof = true,
                Ok(n) => {
                    doff = 0;
                    dlen = n;
                }
                Err(_) => break false,
            }
        }
        if s_eof && d_eof {
            break true;
        }
        if s_eof != d_eof {
            break false;
        }
        let avail = (slen - soff).min(dlen - doff);
        if sbuf[soff..soff + avail] != dbuf[doff..doff + avail] {
            break false;
        }
        soff += avail;
        doff += avail;
    };
    let _ = sys.close_fd(sfd);
    let _ = sys.close_fd(dfd);
    same
}

#[allow(clippy::too_many_arguments)]
fn install_mkdir_parents(
    path: &[u8],
    chmod_last_755: bool,
    announce_all: bool,
    verbose: bool,
    program_name: &[u8],
    locale: LocaleKind,
    verbose_out: &mut Vec<u8>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let clean = strip_trailing_slashes_slice(path);
    if clean.is_empty() || clean == b"." {
        return sys.stat(b".", true).map(|_| ());
    }
    let mut prefix = Vec::with_capacity(clean.len());
    let mut idx = 0usize;
    while idx < clean.len() && clean[idx] == b'/' {
        prefix.push(b'/');
        idx += 1;
    }
    while idx < clean.len() {
        while idx < clean.len() && clean[idx] == b'/' {
            idx += 1;
        }
        if idx >= clean.len() {
            break;
        }
        let start = idx;
        while idx < clean.len() && clean[idx] != b'/' {
            idx += 1;
        }
        if !prefix.is_empty() && !prefix.ends_with(b"/") {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(&clean[start..idx]);
        let is_last = idx >= clean.len();
        match sys.mkdir(&prefix, 0o777) {
            Ok(()) => {
                if !is_last || chmod_last_755 {
                    let _ = sys.chmod_path(&prefix, 0o755);
                }
                if verbose && (announce_all || !is_last) {
                    verbose_out.extend_from_slice(program_name);
                    verbose_out.extend_from_slice(b": creating directory ");
                    verbose_out.extend_from_slice(&quote_shell_escape_always(&prefix, locale));
                    verbose_out.push(b'\n');
                }
            }
            Err(17) => {
                if let Ok(st) = sys.stat(&prefix, true) {
                    if (st.mode & 0o170000) == 0o040000 {
                        continue;
                    }
                }
                return Err(17);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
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
    let mut strip_files = false;
    let mut strip_program: Option<&[u8]> = None;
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
                x if x == b's' as i32 => strip_files = true,
                STRIP_PROG_VAL => strip_program = arg,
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

    if dir_arg && strip_files {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"the strip option may not be used when installing a directory",
            ),
        );
        return 1;
    }
    if dir_arg && target_directory.is_some() {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"target directory not allowed when installing a directory",
            ),
        );
        return 1;
    }

    let (mode, compiled_changes) = if let Some(ms) = mode_spec {
        let Some(changes) = mode_compile(ms) else {
            let mut msg = Vec::from(&b"invalid mode "[..]);
            msg.extend_from_slice(&quote_locale(ms, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        };
        (
            mode_adjust(0, false, 0, &changes) & 0o7777,
            Some(changes),
        )
    } else {
        (0o755, None)
    };

    if strip_program.is_some() && !strip_files {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"WARNING: ignoring --strip-program option as -s option was not specified",
            ),
        );
    }
    if compare_files && strip_files {
        let mut msg = format_error(
            program_name,
            None,
            b"options --compare (-C) and --strip are mutually exclusive",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }
    if compare_files && (mode & !0o0777) != 0 {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"the --compare (-C) option is ignored when you specify a mode with non-permission bits",
            ),
        );
        compare_files = false;
    }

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

    let mut verbose_out = Vec::new();
    let mut ok = true;

    if dir_arg {
        if parsed.operands.is_empty() {
            let mut out = format_error(program_name, None, b"missing file operand");
            append_try_help(&mut out, program_name);
            emit_stderr(sys, &out);
            return 1;
        }
        for &dir in &parsed.operands {
            let prev_dir_mode = sys
                .stat(dir, true)
                .ok()
                .filter(|st| (st.mode & 0o170000) == 0o040000)
                .map(|st| st.mode & 0o7777);
            if let Err(errno) = install_mkdir_parents(
                dir,
                false,
                true,
                verbose,
                program_name,
                locale,
                &mut verbose_out,
                sys,
            ) {
                let mut msg = Vec::from(&b"cannot create directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dir, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
            if owner_uid.is_some() || group_gid.is_some() {
                if let Err(errno) = sys.chown_path(dir, owner_uid, group_gid, true) {
                    let mut msg = Vec::from(&b"cannot change ownership of "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(dir, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    continue;
                }
            }
            let target_dir_mode = match compiled_changes {
                Some(ref ch) => mode_adjust(prev_dir_mode.unwrap_or(0), true, 0, ch) & 0o7777,
                None => 0o755,
            };
            if let Err(errno) = sys.chmod_path(dir, target_dir_mode) {
                let mut msg = Vec::from(&b"cannot change permissions of "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(dir, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
            }
        }
        if !verbose_out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
                return code;
            }
        }
        return i32::from(!ok);
    }

    let (dst_is_dir, dst_arg, mut tdir_needs_create) = if let Some(tdir) = target_directory {
        if no_target_directory {
            let mut out = format_error(
                program_name,
                None,
                b"cannot combine --target-directory (-t) and --no-target-directory (-T)",
            );
            append_try_help(&mut out, program_name);
            emit_stderr(sys, &out);
            return 1;
        }
        if parsed.operands.is_empty() {
            let mut out = format_error(program_name, None, b"missing file operand");
            append_try_help(&mut out, program_name);
            emit_stderr(sys, &out);
            return 1;
        }
        match sys.stat(tdir, true) {
            Ok(st) if (st.mode & 0o170000) == 0o040000 => (true, tdir.to_vec(), false),
            Ok(_) => {
                let mut msg = Vec::from(&b"failed to access "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(tdir, locale));
                emit_stderr(sys, &format_error(program_name, Some(20), &msg));
                return 1;
            }
            Err(2) if create_leading => (true, tdir.to_vec(), true),
            Err(errno) => {
                let mut msg = Vec::from(&b"failed to access "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(tdir, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        }
    } else {
        match check_missing_operands(
            &parsed.operands,
            None,
            no_target_directory,
            program_name,
            locale,
            sys,
        ) {
            Ok((is_d, dst)) => (is_d, dst, false),
            Err(()) => return 1,
        }
    };

    let srcs: &[&[u8]] = if target_directory.is_some() {
        &parsed.operands
    } else {
        &parsed.operands[..parsed.operands.len() - 1]
    };

    let mut created_set = BTreeSet::new();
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
        if tdir_needs_create {
            if let Err(errno) = install_mkdir_parents(
                &dst_arg,
                true,
                true,
                verbose,
                program_name,
                locale,
                &mut verbose_out,
                sys,
            ) {
                let mut msg = Vec::from(&b"cannot create directory "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&dst_arg, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                break;
            }
            tdir_needs_create = false;
        }
        let dst_path = target_path_for(src, &dst_arg, dst_is_dir, false);
        if create_leading && !dst_is_dir {
            if let Some(pos) = dst_path.iter().rposition(|&b| b == b'/') {
                if pos > 0 {
                    if let Err(errno) = install_mkdir_parents(
                        &dst_path[..pos],
                        true,
                        true,
                        verbose,
                        program_name,
                        locale,
                        &mut verbose_out,
                        sys,
                    ) {
                        let mut msg = Vec::from(&b"cannot create directory "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(&dst_path[..pos], locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        ok = false;
                        continue;
                    }
                }
            }
        }
        let dst_lstat = sys.stat(&dst_path, false).ok();
        if let Some(ref dst_st) = dst_lstat {
            if src_st.dev == dst_st.dev && src_st.ino == dst_st.ino {
                let mut msg = quote_shell_escape_always(src, locale);
                msg.extend_from_slice(b" and ");
                msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                msg.extend_from_slice(b" are the same file");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
                continue;
            }
            if !check_not_just_created(
                dst_st,
                &dst_path,
                src,
                &created_set,
                backup_type,
                program_name,
                locale,
                sys,
            ) {
                ok = false;
                continue;
            }
        }
        if compare_files {
            if let Some(ref dst_st) = dst_lstat {
                let want_uid = owner_uid.unwrap_or_else(|| sys.getuid());
                let want_gid = group_gid.unwrap_or_else(|| sys.getgid());
                if (dst_st.mode & 0o170000) == 0o100000
                    && (dst_st.mode & 0o7777) == mode
                    && dst_st.uid == want_uid
                    && dst_st.gid == want_gid
                    && dst_st.size == src_st.size
                    && files_have_identical_content(src, &dst_path, sys)
                {
                    if preserve_timestamps {
                        if let Err(errno) = sys.utimensat_path(
                            None,
                            Some(&dst_path),
                            Some([
                                (src_st.atime_sec, src_st.atime_nsec),
                                (src_st.mtime_sec, src_st.mtime_nsec),
                            ]),
                            false,
                        ) {
                            let mut msg = Vec::from(&b"cannot set timestamps for "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                            ok = false;
                        }
                    }
                    continue;
                }
            }
        }
        let mut bkp_note = None;
        let mut removed_existing = false;
        if dst_lstat.is_some() {
            if backup_type != BackupType::None {
                match make_backup(&dst_path, backup_type, &backup_suffix, program_name, locale, sys) {
                    Ok(b) => bkp_note = b,
                    Err(()) => {
                        ok = false;
                        continue;
                    }
                }
            } else {
                if let Err(errno) = sys.unlink(&dst_path) {
                    if errno != 2 {
                        let mut msg = Vec::from(&b"cannot remove "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        ok = false;
                        continue;
                    }
                } else {
                    removed_existing = true;
                }
            }
        }
        if copy_reg_bytes(src, &dst_path, 0o600, false, false, program_name, locale, sys).is_err() {
            ok = false;
            continue;
        }
        record_just_created(&mut created_set, &dst_path, sys);
        if verbose {
            if removed_existing {
                verbose_out.extend_from_slice(b"removed ");
                verbose_out.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                verbose_out.push(b'\n');
            }
            verbose_out.extend_from_slice(&quote_shell_escape_always(src, locale));
            verbose_out.extend_from_slice(b" -> ");
            verbose_out.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
            if let Some(bkp) = bkp_note {
                verbose_out.extend_from_slice(b" (backup: ");
                verbose_out.extend_from_slice(&quote_shell_escape_always(&bkp, locale));
                verbose_out.push(b')');
            }
            verbose_out.push(b'\n');
            if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
                return code;
            }
            verbose_out.clear();
        }
        if strip_files {
            let prog = strip_program.unwrap_or(b"strip");
            let safe_dst: Vec<u8> = if dst_path.starts_with(b"-") {
                let mut v = Vec::from(&b"./"[..]);
                v.extend_from_slice(&dst_path);
                v
            } else {
                dst_path.clone()
            };
            match sys.spawn_exec(prog, &[prog, &safe_dst], false) {
                Ok(_) => match sys.wait_any_child(false) {
                    Ok(Some((_, TimeoutOutcome::Exited { code: 0, .. }))) => {}
                    Ok(Some(_)) => {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"strip process terminated abnormally"),
                        );
                        let _ = sys.unlink(&dst_path);
                        ok = false;
                        continue;
                    }
                    Ok(None) => {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"waiting for strip"),
                        );
                        let _ = sys.unlink(&dst_path);
                        ok = false;
                        continue;
                    }
                    Err(errno) => {
                        emit_stderr(
                            sys,
                            &format_error(program_name, Some(errno), b"waiting for strip"),
                        );
                        let _ = sys.unlink(&dst_path);
                        ok = false;
                        continue;
                    }
                },
                Err(errno) => {
                    let mut msg = Vec::from(if prog == b"strip" {
                        &b"cannot run "[..]
                    } else {
                        &b"cannot run strip program "[..]
                    });
                    msg.extend_from_slice(&quote_shell_escape_always(prog, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    let _ = sys.unlink(&dst_path);
                    ok = false;
                    continue;
                }
            }
        }
        if preserve_timestamps {
            if let Err(errno) = sys.utimensat_path(
                None,
                Some(&dst_path),
                Some([(src_st.atime_sec, src_st.atime_nsec), (src_st.mtime_sec, src_st.mtime_nsec)]),
                false,
            ) {
                let mut msg = Vec::from(&b"cannot set timestamps for "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
        }
        if owner_uid.is_some() || group_gid.is_some() {
            if let Err(errno) = sys.chown_path(&dst_path, owner_uid, group_gid, false) {
                let mut msg = Vec::from(&b"cannot change ownership of "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                ok = false;
                continue;
            }
        }
        if let Err(errno) = sys.chmod_path(&dst_path, mode) {
            let mut msg = Vec::from(&b"cannot change permissions of "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(&dst_path, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            ok = false;
        }
    }

    if !verbose_out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}

#[cfg(test)]
mod tests {
    use super::run;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn install_regular_file_ownership_does_not_fail_on_target_and_chmods() {
        let mut sys = MockSys::default();
        sys.files.insert(b"src.bin".to_vec(), b"elf".to_vec());
        // Pre-existing symlink target should be unlinked/replaced cleanly without traversing symlink for chown
        sys.files.insert(b"victim".to_vec(), b"safe".to_vec());
        sys.symlinks.insert(b"dst.bin".to_vec(), b"victim".to_vec());
        let args: &[&[u8]] = &[b"-o", b"1000", b"-g", b"1000", b"-m", b"755", b"src.bin", b"dst.bin"];
        assert_eq!(run(b"install", args, &mut sys), 0);
        assert_eq!(sys.files.get(b"dst.bin".as_slice()).unwrap(), b"elf");
        assert_eq!(sys.files.get(b"victim".as_slice()).unwrap(), b"safe");
    }

    #[test]
    fn install_base0_ids_and_compare_unreadable_files_return_false() {
        // F34: base-0 numeric parsing (octal & hex)
        assert_eq!(super::parse_u32_id(b"010"), Some(8));
        assert_eq!(super::parse_u32_id(b"0x10"), Some(16));
        assert_eq!(super::parse_u32_id(b"0X1f"), Some(31));
        assert_eq!(super::parse_u32_id(b"10"), Some(10));
        assert_eq!(super::parse_u32_id(b"0"), Some(0));
        assert_eq!(super::parse_u32_id(b"08"), None);

        // F35: two unreadable files must NEVER compare equal
        let mut sys = MockSys::default();
        assert!(!super::files_have_identical_content(b"no_src", b"no_dst", &mut sys));
        sys.files.insert(b"same_a".to_vec(), b"identical".to_vec());
        sys.files.insert(b"same_b".to_vec(), b"identical".to_vec());
        assert!(super::files_have_identical_content(b"same_a", b"same_b", &mut sys));
        sys.files.insert(b"diff_b".to_vec(), b"different".to_vec());
        assert!(!super::files_have_identical_content(b"same_a", b"diff_b", &mut sys));
    }
}
