// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_missing_operand, format_version};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::mode::{S_IRWXUGO, mode_adjust, mode_compile};
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_core::wc_core::mkdir_default_mode;
use rustbox_sys::primitives::{EntryOp, Sys};

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const SPECS: [OptSpec<'static>; 5] = [
    OptSpec::req("mode", b'm'),
    OptSpec::flag("parents", b'p'),
    OptSpec::flag("verbose", b'v'),
    OptSpec::long_opt("context", b'Z' as i32),
    OptSpec::short_flag(b'Z'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
            " [OPTION]... DIRECTORY...\n",
            "Create the DIRECTORY(ies), if they do not already exist.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -m, --mode=MODE\n",
            "         set file mode (as in chmod), not a=rwx - umask\n",
            "  -p, --parents\n",
            "         no error if existing, make parent directories as needed,\n",
            "         with their file modes unaffected by any -m option\n",
            "  -v, --verbose\n",
            "         print a message for each created directory\n",
            "  -Z\n",
            "         set SELinux security context of each created directory\n",
            "         to the default type\n",
            "      --context[=CTX]\n",
            "         like -Z, or if CTX is specified then set the\n",
            "         SELinux or SMACK security context to CTX\n",
        )
        .as_bytes(),
        b"",
        "mkdir",
    )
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

    let mut mode_str: Option<&[u8]> = None;
    let mut parents = false;
    let mut verbose = false;

    for ev in &parsed.events {
        match *ev {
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
                    &format_version("mkdir", &["David MacKenzie"]),
                    1,
                );
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'm' as i32 => mode_str = arg,
                x if x == b'p' as i32 => parents = true,
                x if x == b'v' as i32 => verbose = true,
                x if x == b'Z' as i32 => {
                    emit_stderr(sys, b"mkdir: security contexts are unsupported\n");
                    return 1;
                }
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let umask_val = sys.get_umask();
    let default_mode = mkdir_default_mode(umask_val);
    let target_mode = if let Some(ms) = mode_str {
        let Some(changes) = mode_compile(ms) else {
            let mut msg = Vec::from(&b"invalid mode "[..]);
            msg.extend_from_slice(&quote_locale(ms, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        };
        mode_adjust(S_IRWXUGO, true, umask_val, &changes) & 0o7777
    } else {
        default_mode
    };

    if let Err(e) = sys.entry_inputs(&parsed.operands, parents, EntryOp::MakeDir) {
        emit_stderr(sys, e.as_bytes());
        return 1;
    }
    let mut ok = true;
    let mut verbose_out = Vec::new();

    let emit_created = |vout: &mut Vec<u8>, path: &[u8]| {
        if verbose {
            push_bytes!(
                vout,
                program_name,
                b": created directory ",
                &quote_shell_escape_always(path, locale)
            );
            vout.push(b'\n');
        }
    };

    for &dir in &parsed.operands {
        if !parents || dir.is_empty() {
            match sys.make_directory(
                dir,
                if mode_str.is_some() {
                    target_mode
                } else {
                    S_IRWXUGO
                },
                mode_str.is_some(),
            ) {
                Ok(()) => {
                    emit_created(&mut verbose_out, dir);
                }
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot create directory "[..]);
                    msg.extend_from_slice(&quote_locale(dir, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                }
            }
        } else {
            let trimmed_len = {
                let mut end = dir.len();
                while end > 1 && dir[end - 1] == b'/' {
                    end -= 1;
                }
                end
            };
            let clean = &dir[..trimmed_len];
            let mut prefix = Vec::with_capacity(clean.len());
            let mut idx = 0usize;
            while idx < clean.len() && clean[idx] == b'/' {
                prefix.push(b'/');
                idx += 1;
            }
            if idx >= clean.len() {
                continue;
            }
            let parent_mode = default_mode | 0o300;
            let mut comp_failed = false;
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
                let exact = if is_last {
                    mode_str.map(|_| target_mode)
                } else {
                    ((umask_val & 0o300) != 0).then_some(parent_mode)
                };
                match sys.make_directory(&prefix, exact.unwrap_or(S_IRWXUGO), exact.is_some()) {
                    Ok(()) => {
                        emit_created(&mut verbose_out, &prefix);
                    }
                    Err(17) => {
                        if sys.entry_is_directory(&prefix) {
                            continue;
                        }
                        let mut msg = Vec::from(&b"cannot create directory "[..]);
                        msg.extend_from_slice(&quote_locale(&prefix, locale));
                        emit_stderr(sys, &format_error(program_name, Some(17), &msg));
                        comp_failed = true;
                        break;
                    }
                    Err(errno) => {
                        let mut msg = Vec::from(&b"cannot create directory "[..]);
                        msg.extend_from_slice(&quote_locale(&prefix, locale));
                        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                        comp_failed = true;
                        break;
                    }
                }
            }
            if comp_failed {
                ok = false;
            }
        }
    }

    if !verbose_out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &verbose_out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
