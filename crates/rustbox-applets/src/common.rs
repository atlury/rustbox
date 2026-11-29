// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_core::locale::{LocaleKind, detect_locale};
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
