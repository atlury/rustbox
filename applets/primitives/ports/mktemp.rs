// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{append_try_help, format_error, format_version};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::path::base_name;
use rustbox_core::quote::quote_locale;
use rustbox_sys::primitives::{EntryOp, Sys};

use crate::common::{current_locale, emit_stderr};

const SUFFIX_VAL: i32 = 128;
const EEXIST: i32 = 17;
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec::flag("directory", b'd'),
    OptSpec::flag("quiet", b'q'),
    OptSpec::flag("dry-run", b'u'),
    OptSpec::long_req("suffix", SUFFIX_VAL),
    OptSpec::long_opt("tmpdir", b'p' as i32),
    OptSpec::short_req(b'p'),
    OptSpec::short_flag(b't'),
    OptSpec::short_flag(b'V'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
            " [OPTION]... [TEMPLATE]\n",
            "Create a temporary file or directory, safely, and print its name.\n",
            "TEMPLATE must contain at least 3 consecutive 'X's in last component.\n",
            "If TEMPLATE is not specified, use tmp.XXXXXXXXXX, and --tmpdir is implied.\n",
            "Files are created u+rw, and directories u+rwx, minus umask restrictions.\n\n",
            "  -d, --directory\n",
            "         create a directory, not a file\n",
            "  -u, --dry-run\n",
            "         do not create anything; merely print a name (\x75nsafe)\n",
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
        b"",
        "mktemp",
    )
}

pub(crate) fn fill_random_xs(slice: &mut [u8], sys: &mut Sys) -> Result<(), i32> {
    // 62 * 4 = 248: reject [248..=255] so `% 62` has zero modulo bias.
    const UNBIASED_LIMIT: u8 = (BASE62.len() * 4) as u8;
    let mut pool = [0u8; 32];
    let mut idx = pool.len();
    for out in slice {
        let b = loop {
            if idx == pool.len() {
                sys.random_bytes(&mut pool)?;
                idx = 0;
            }
            let cand = pool[idx];
            idx += 1;
            if cand < UNBIASED_LIMIT {
                break cand;
            }
        };
        *out = BASE62[usize::from(b) % BASE62.len()];
    }
    Ok(())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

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
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("mktemp", &["Jim Meyering", "Eric Blake"]),
                    1,
                );
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("mktemp", &["Jim Meyering", "Eric Blake"]),
                    1,
                );
            }
            _ => {}
        }
    }

    if parsed.operands.len() >= 2 {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"too many templates"),
        );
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

    let (full_template, suffix_len) = if let Some(sfx) = suffix_arg {
        if !raw_template.ends_with(b"X") {
            let mut msg = Vec::from(&b"with --suffix, template "[..]);
            push_bytes!(msg, &quote_locale(raw_template, locale), b" must end in X");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        }
        let mut combined = raw_template.to_vec();
        combined.extend_from_slice(sfx);
        (combined, sfx.len())
    } else {
        let sfx_start = raw_template
            .iter()
            .rposition(|&b| b == b'X')
            .map_or(raw_template.len(), |idx| idx + 1);
        (raw_template.to_vec(), raw_template.len() - sfx_start)
    };

    let suffix_slice = &full_template[full_template.len() - suffix_len..];
    if !suffix_slice.is_empty() && base_name(suffix_slice) != suffix_slice {
        let mut msg = Vec::from(&b"invalid suffix "[..]);
        push_bytes!(
            msg,
            &quote_locale(suffix_slice, locale),
            b", contains directory separator"
        );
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
        msg.extend_from_slice(&quote_locale(raw_template, locale));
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
            push_bytes!(
                msg,
                &quote_locale(&full_template, locale),
                b", contains directory separator"
            );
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

    let op = if dry_run {
        EntryOp::TempName
    } else if create_dir {
        EntryOp::TempDir
    } else {
        EntryOp::TempFile
    };
    if let Err(e) = sys.entry_inputs(&[&final_template], false, op) {
        if !quiet {
            emit_stderr(sys, e.as_bytes());
        }
        return 1;
    }
    let mut created = false;
    let mut last_err = 0;
    for _ in 0..128 {
        if let Err(e) = fill_random_xs(&mut candidate[x_start..x_stop], sys) {
            last_err = e;
            break;
        }
        if dry_run {
            let vacant = match sys.unused_temporary(&candidate) {
                Ok(v) => v,
                Err(e) => {
                    last_err = e;
                    break;
                }
            };
            if vacant {
                created = true;
                break;
            }
            last_err = EEXIST;
            continue;
        }
        let res = if create_dir {
            sys.make_directory(&candidate, 0o700, false)
        } else {
            sys.create_temporary(&candidate)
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
    if sys.write_stdout(&line).is_err() {
        if !dry_run {
            if create_dir {
                let _ = sys.remove_directory(&candidate);
            } else {
                let _ = sys.unlink_temporary(&candidate);
            }
        }
        if !quiet {
            emit_stderr(sys, &format_error(program_name, Some(32), b"write error"));
        }
        return 1;
    }

    0
}
