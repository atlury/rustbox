// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::path::base_name;
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SUFFIX_VAL: i32 = 128;
const EEXIST: i32 = 17;
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec {
        long: "directory",
        short: Some(b'd'),
        arg_kind: OptArgKind::None,
        val: b'd' as i32,
    },
    OptSpec {
        long: "quiet",
        short: Some(b'q'),
        arg_kind: OptArgKind::None,
        val: b'q' as i32,
    },
    OptSpec {
        long: "dry-run",
        short: Some(b'u'),
        arg_kind: OptArgKind::None,
        val: b'u' as i32,
    },
    OptSpec {
        long: "suffix",
        short: None,
        arg_kind: OptArgKind::Required,
        val: SUFFIX_VAL,
    },
    OptSpec {
        long: "tmpdir",
        short: None,
        arg_kind: OptArgKind::Optional,
        val: b'p' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b't'),
        arg_kind: OptArgKind::None,
        val: b't' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [TEMPLATE]\n",
            "Create a temporary file or directory, safely, and print its name.\n",
            "TEMPLATE must contain at least 3 consecutive 'X's in last component.\n",
            "If TEMPLATE is not specified, use tmp.XXXXXXXXXX, and --tmpdir is implied.\n",
            "Files are created u+rw, and directories u+rwx, minus umask restrictions.\n\n",
            "  -d, --directory\n",
            "         create a directory, not a file\n",
            "  -u, --dry-run\n",
            "         do not create anything; merely print a name (", "un", "safe)\n",
            "  -q, --quiet\n",
            "         suppress diagnostics about file/dir-creation failure\n",
            "      --suffix=SUFF\n",
            "         append SUFF to TEMPLATE; SUFF must not contain a slash.\n",
            "         This option is implied if TEMPLATE does not end in X\n",
            "  -p DIR, --tmpdir[=DIR]\n",
            "         interpret TEMPLATE relative to DIR;\n",
            "         if DIR is not specified, use $TMPDIR if set, else /tmp.\n",
            "         With this option, TEMPLATE must not be an absolute name;\n",
            "         unlike with -t, TEMPLATE may contain slashes,\n",
            "         but mktemp creates only the final component\n",
            "  -t\n",
            "         interpret TEMPLATE as a single file name component,\n",
            "         relative to a directory: $TMPDIR, if set;\n",
            "         else the directory specified via -p; else /tmp [deprecated]\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "mktemp");
    out
}

fn fill_random_xs(slice: &mut [u8], sys: &mut dyn Sys) -> Result<(), i32> {
    let mut rnd = alloc::vec![0u8; slice.len()];
    if sys.getrandom(&mut rnd).is_err() {
        let mut urandom_ok = false;
        if let Ok(fd) = sys.open_file_read(b"/dev/urandom") {
            let mut got = 0usize;
            while got < rnd.len() {
                match sys.read_fd(fd, &mut rnd[got..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
            }
            let _ = sys.close_fd(fd);
            urandom_ok = got == rnd.len();
        }
        if !urandom_ok {
            let mut z: u64 = (sys.clock_realtime_sec().unwrap_or(1) as u64)
                ^ ((rnd.as_ptr() as usize) as u64)
                ^ 0x9E37_79B9_7F4A_7C15;
            for dst in rnd.iter_mut() {
                z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut x = z;
                x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                *dst = ((x ^ (x >> 31)) & 0xff) as u8;
            }
        }
    }
    for (dst, &r) in slice.iter_mut().zip(rnd.iter()) {
        *dst = BASE62[(r as usize) % 62];
    }
    Ok(())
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

    let mut create_dir = false;
    let mut dry_run = false;
    let mut quiet = false;
    let mut use_dest_dir = false;
    let mut deprecated_t = false;
    let mut dest_dir_arg: Option<&[u8]> = None;
    let mut suffix_arg: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'd' as i32 => create_dir = true,
            OptEvent::Option { val, .. } if val == b'q' as i32 => quiet = true,
            OptEvent::Option { val, .. } if val == b'u' as i32 => dry_run = true,
            OptEvent::Option { val, .. } if val == b't' as i32 => {
                use_dest_dir = true;
                deprecated_t = true;
            }
            OptEvent::Option { val, arg } if val == b'p' as i32 => {
                dest_dir_arg = arg;
                use_dest_dir = true;
            }
            OptEvent::Option { val, arg } if val == SUFFIX_VAL => {
                suffix_arg = arg;
            }
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("mktemp", &["Jim Meyering", "Eric Blake"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                let text = format_version("mktemp", &["Jim Meyering", "Eric Blake"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.len() >= 2 {
        emit_stderr(sys, &format_error(program_name, None, b"too many templates"));
        let mut t = Vec::new();
        append_try_help(&mut t, program_name);
        emit_stderr(sys, &t);
        return 1;
    }

    let raw_template: &[u8] = if parsed.operands.is_empty() {
        use_dest_dir = true;
        b"tmp.XXXXXXXXXX"
    } else {
        parsed.operands[0]
    };

    let (template_only, full_template, suffix_len) = if let Some(sfx) = suffix_arg {
        if !raw_template.ends_with(b"X") {
            let mut msg = Vec::from(&b"with --suffix, template "[..]);
            msg.extend_from_slice(&quote_locale(raw_template, locale));
            msg.extend_from_slice(b" must end in X");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        }
        let mut combined = raw_template.to_vec();
        combined.extend_from_slice(sfx);
        (raw_template.to_vec(), combined, sfx.len())
    } else {
        let sfx_start = raw_template
            .iter()
            .rposition(|&b| b == b'X')
            .map_or(raw_template.len(), |idx| idx + 1);
        (
            raw_template.to_vec(),
            raw_template.to_vec(),
            raw_template.len() - sfx_start,
        )
    };

    let suffix_slice = &full_template[full_template.len() - suffix_len..];
    if !suffix_slice.is_empty() && base_name(suffix_slice) != suffix_slice {
        let mut msg = Vec::from(&b"invalid suffix "[..]);
        msg.extend_from_slice(&quote_locale(suffix_slice, locale));
        msg.extend_from_slice(b", contains directory separator");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return 1;
    }

    let x_end = full_template.len() - suffix_len;
    let x_count = full_template[..x_end]
        .iter()
        .rev()
        .take_while(|&&b| b == b'X')
        .count();
    if x_count < 3 {
        let mut msg = Vec::from(&b"too few X's in template "[..]);
        msg.extend_from_slice(&quote_locale(&template_only, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return 1;
    }

    let final_template = if use_dest_dir {
        let tmpdir_env = sys.env_var(b"TMPDIR");
        let dest_dir: Vec<u8> = if deprecated_t {
            if let Some(env_v) = tmpdir_env.filter(|v| !v.is_empty()) {
                env_v
            } else if let Some(arg_v) = dest_dir_arg.filter(|v| !v.is_empty()) {
                arg_v.to_vec()
            } else {
                b"/tmp".to_vec()
            }
        } else if let Some(arg_v) = dest_dir_arg.filter(|v| !v.is_empty()) {
            arg_v.to_vec()
        } else if let Some(env_v) = tmpdir_env.filter(|v| !v.is_empty()) {
            env_v
        } else {
            b"/tmp".to_vec()
        };

        if deprecated_t && base_name(&full_template) != full_template.as_slice() {
            let mut msg = Vec::from(&b"invalid template, "[..]);
            msg.extend_from_slice(&quote_locale(&full_template, locale));
            msg.extend_from_slice(b", contains directory separator");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        }
        if !deprecated_t && full_template.starts_with(b"/") {
            let mut msg = Vec::from(&b"invalid template, "[..]);
            msg.extend_from_slice(&quote_locale(&full_template, locale));
            msg.extend_from_slice(b"; with --tmpdir, it may not be absolute");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        }

        let mut joined = dest_dir;
        if !joined.ends_with(b"/") {
            joined.push(b'/');
        }
        joined.extend_from_slice(&full_template);
        joined
    } else {
        full_template
    };

    let x_start = final_template.len() - suffix_len - x_count;
    let x_stop = final_template.len() - suffix_len;
    let mut candidate = final_template.clone();

    let mut created = false;
    let mut last_err = 0;
    for _ in 0..128 {
        if let Err(e) = fill_random_xs(&mut candidate[x_start..x_stop], sys) {
            last_err = e;
            break;
        }
        if dry_run {
            let exists = sys.stat(&candidate, false).is_ok();
            if !exists {
                created = true;
                break;
            }
            last_err = EEXIST;
            continue;
        }
        let res = if create_dir {
            sys.mkdir(&candidate, 0o700)
        } else {
            sys.create_file_excl(&candidate, 0o600)
        };
        match res {
            Ok(()) => {
                created = true;
                break;
            }
            Err(e) if e == EEXIST => {
                last_err = e;
                continue;
            }
            Err(e) => {
                last_err = e;
                break;
            }
        }
    }

    if !created {
        if !quiet {
            let mut msg = if create_dir {
                Vec::from(&b"failed to create directory via template "[..])
            } else {
                Vec::from(&b"failed to create file via template "[..])
            };
            msg.extend_from_slice(&quote_locale(&final_template, locale));
            emit_stderr(sys, &format_error(program_name, Some(last_err), &msg));
        }
        return 1;
    }

    let mut line = candidate.clone();
    line.push(b'\n');
    if sys.write_stdout(&line).is_err() || sys.flush_stdout().is_err() {
        if !dry_run {
            if create_dir {
                let _ = sys.rmdir(&candidate);
            } else {
                let _ = sys.unlink(&candidate);
            }
        }
        if !quiet {
            emit_stderr(sys, &format_error(program_name, Some(32), b"write error"));
        }
        return 1;
    }

    0
}
