// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_core::getopt::{OptArgKind, OptSpec};
use rustbox_core::locale::{LocaleKind, detect_locale};
use rustbox_core::mode::{MODE_RW_UGO, S_IRWXUGO, mode_adjust, mode_compile};
use rustbox_core::quote::{QuotingStyle, parse_quoting_style};
use rustbox_sys::Sys;

pub fn current_locale(sys: &dyn Sys) -> LocaleKind {
    let lc_all = sys.env_var(b"LC_ALL");
    let lc_ctype = sys.env_var(b"LC_CTYPE");
    let lang = sys.env_var(b"LANG");
    detect_locale(
        lc_all.as_deref(),
        lc_ctype.as_deref(),
        lang.as_deref(),
    )
}

pub fn is_posixly_correct(sys: &dyn Sys) -> bool {
    sys.env_var(b"POSIXLY_CORRECT").is_some()
}

pub fn resolve_quoting_style(
    sys: &dyn Sys,
    use_nuls: bool,
    force_quote_check: bool,
) -> Option<QuotingStyle> {
    if use_nuls {
        return None;
    }
    if !force_quote_check && !sys.is_tty(1) {
        return None;
    }
    let style = match sys.env_var(b"QUOTING_STYLE") {
        Some(val) => parse_quoting_style(&val).unwrap_or(QuotingStyle::ShellEscape),
        None => QuotingStyle::ShellEscape,
    };
    if style == QuotingStyle::Literal {
        None
    } else {
        Some(style)
    }
}

pub fn write_stdout_checked(
    sys: &mut dyn Sys,
    program_name: &[u8],
    data: &[u8],
    err_exit: i32,
) -> Result<(), i32> {
    if let Err(errno) = sys.write_stdout(data) {
        let msg = format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return Err(err_exit);
    }
    if let Err(errno) = sys.flush_stdout() {
        let msg = format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return Err(err_exit);
    }
    Ok(())
}

pub fn finish_stdout(sys: &mut dyn Sys, program_name: &[u8], ok_code: i32, err_exit: i32) -> i32 {
    if let Err(errno) = sys.flush_stdout() {
        let msg = format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return err_exit;
    }
    ok_code
}

pub fn emit_stderr(sys: &mut dyn Sys, bytes: &[u8]) {
    let _ = sys.write_stderr(bytes);
}

pub fn append_line(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(bytes);
    buf.push(b'\n');
}

pub const MODE_AND_CONTEXT_SPECS: [OptSpec<'static>; 3] = [
    OptSpec {
        long: "mode",
        short: Some(b'm'),
        arg_kind: OptArgKind::Required,
        val: b'm' as i32,
    },
    OptSpec {
        long: "context",
        short: None,
        arg_kind: OptArgKind::Optional,
        val: b'Z' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'Z'),
        arg_kind: OptArgKind::None,
        val: b'Z' as i32,
    },
];

pub const MODE_AND_CONTEXT_HELP: &[u8] = concat!(
    "Mandatory arguments to long options are mandatory for short options too.\n",
    "  -m, --mode=MODE\n",
    "         set file permission bits to MODE, not a=rw - umask\n",
    "  -Z\n",
    "         set the SELinux security context to default type\n",
    "      --context[=CTX]\n",
    "         like -Z, or if CTX is specified then set the\n",
    "         SELinux or SMACK security context to CTX\n",
)
.as_bytes();

/// No-SELinux builds warn when an explicit `--context=CTX` value is given.
pub fn warn_ignoring_context(program_name: &[u8], arg: Option<&[u8]>, sys: &mut dyn Sys) {
    if arg.is_some() {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"warning: ignoring --context; it requires an SELinux/SMACK-enabled kernel",
            ),
        );
    }
}

/// Compile and resolve `-m MODE` against `MODE_RW_UGO` and the process umask.
pub fn resolve_creation_mode(
    program_name: &[u8],
    specified_mode: Option<&[u8]>,
    sys: &mut dyn Sys,
) -> Result<u32, i32> {
    let Some(mode_str) = specified_mode else {
        return Ok(MODE_RW_UGO);
    };
    let Some(changes) = mode_compile(mode_str) else {
        emit_stderr(sys, &format_error(program_name, None, b"invalid mode"));
        return Err(1);
    };
    let umask_val = sys.get_umask();
    let newmode = mode_adjust(MODE_RW_UGO, false, umask_val, &changes);
    if (newmode & !S_IRWXUGO) != 0 {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"mode must specify only file permission bits",
            ),
        );
        return Err(1);
    }
    Ok(newmode)
}

/// Read all bytes from standard input until EOF.
pub fn read_all_stdin(sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = sys.read_stdin(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Read all bytes from `path`, or from standard input when `path == b"-"`.
pub fn read_input_or_stdin(path: &[u8], sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    if path == b"-" {
        read_all_stdin(sys)
    } else {
        sys.read_file(path)
    }
}
