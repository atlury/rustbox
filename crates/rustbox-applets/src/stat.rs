// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_error, format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{linux_major, linux_minor};
use rustbox_core::passwd::{lookup_group_by_gid, lookup_passwd_by_uid};
use rustbox_core::quote::{
    QuotingStyle, quote_locale, quote_shell_escape_always, quote_with_style,
};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_core::wc_core::stat_perm_bits;
use rustbox_sys::{FileStat, StatFsInfo, Sys};

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, resolve_quoting_style, write_stdout_checked,
};

const CACHED_VAL: i32 = 256;
const PRINTF_VAL: i32 = 257;

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "dereference", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "file-system", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "cached", short: None, arg_kind: OptArgKind::Required, val: CACHED_VAL },
    OptSpec { long: "format", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "printf", short: None, arg_kind: OptArgKind::Required, val: PRINTF_VAL },
    OptSpec { long: "terse", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
];

const CACHED_ENTRIES: [(&[u8], u8); 3] = [
    (b"always", 0),
    (b"never", 1),
    (b"default", 2),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE...\n",
            "Display file or file system status.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -L, --dereference\n",
            "         follow links\n",
            "  -f, --file-system\n",
            "         display file system status instead of file status\n",
            "      --cached=MODE\n",
            "         specify how to use cached attributes;\n",
            "         useful on remote file systems. See MODE below\n",
            "  -c, --format=FORMAT\n",
            "         use the specified FORMAT instead of the default;\n",
            "         output a newline after each use of FORMAT\n",
            "      --printf=FORMAT\n",
            "         like --format, but interpret backslash escapes,\n",
            "         and do not output a mandatory trailing newline;\n",
            "         if you want a newline, include \\n in FORMAT\n",
            "  -t, --terse\n",
            "         print the information in terse form\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nThe MODE argument of --cached can be: always, never, or default.\n",
            "'always' will use cached attributes if available, while\n",
            "'never' will try to synchronize with the latest attributes, and\n",
            "'default' will leave it up to the underlying file system.\n\n",
            "The valid format sequences for files (without --file-system):\n\n",
            "  %a   permission bits in octal (see '#' and '0' printf flags)\n",
            "  %A   permission bits and file type in human readable form\n",
            "  %b   number of blocks allocated (see %B)\n",
            "  %B   the size in bytes of each block reported by %b\n",
            "  %C   SELinux security context string\n",
            "  %d   device number in decimal (st_dev)\n",
            "  %D   device number in hex (st_dev)\n",
            "  %Hd  major device number in decimal\n",
            "  %Ld  minor device number in decimal\n",
            "  %f   raw mode in hex\n",
            "  %F   file type\n",
            "  %g   group ID of owner\n",
            "  %G   group name of owner\n",
            "  %h   number of hard links\n",
            "  %i   inode number\n",
            "  %m   mount point\n",
            "  %n   file name\n",
            "  %Qn  quoted file name\n",
            "  %N   quoted file name with dereference if symbolic link\n",
            "  %o   optimal I/O transfer size hint\n",
            "  %s   total size, in bytes\n",
            "  %r   device type in decimal (st_rdev)\n",
            "  %R   device type in hex (st_rdev)\n",
            "  %Hr  major device type in decimal, for character/block device special files\n",
            "  %Lr  minor device type in decimal, for character/block device special files\n",
            "  %t   major device type in hex, for character/block device special files\n",
            "  %T   minor device type in hex, for character/block device special files\n",
            "  %u   user ID of owner\n",
            "  %U   user name of owner\n",
            "  %w   time of file birth, human-readable; - if unknown\n",
            "  %W   time of file birth, seconds since Epoch; 0 if unknown\n",
            "  %x   time of last access, human-readable\n",
            "  %X   time of last access, seconds since Epoch\n",
            "  %y   time of last data modification, human-readable\n",
            "  %Y   time of last data modification, seconds since Epoch\n",
            "  %z   time of last status change, human-readable\n",
            "  %Z   time of last status change, seconds since Epoch\n\n",
            "Valid format sequences for file systems:\n\n",
            "  %a   free blocks available to non-superuser\n",
            "  %b   total data blocks in file system\n",
            "  %c   total file nodes in file system\n",
            "  %d   free file nodes in file system\n",
            "  %f   free blocks in file system\n",
            "  %i   file system ID in hex\n",
            "  %l   maximum length of filenames\n",
            "  %n   file name\n",
            "  %Qn  quoted file name\n",
            "  %s   block size (for faster transfers)\n",
            "  %S   fundamental block size (for block counts)\n",
            "  %t   file system type in hex\n",
            "  %T   file system type in human readable form\n\n",
            "--terse is equivalent to the following FORMAT:\n",
            "    %Qn %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o %C\n",
            "--terse --file-system is equivalent to the following FORMAT:\n",
            "    %Qn %i %l %t %s %S %b %f %a %c %d\n",
        )
        .as_bytes(),
    );
    append_usage_builtin_warning(&mut out, "stat");
    append_ancillary_info(&mut out, "stat");
    out
}

fn file_type_str(mode: u32, size: i64) -> &'static [u8] {
    match mode & 0o170000 {
        0o140000 => b"socket",
        0o120000 => b"symbolic link",
        0o100000 => {
            if size == 0 {
                b"regular empty file"
            } else {
                b"regular file"
            }
        }
        0o060000 => b"block special file",
        0o040000 => b"directory",
        0o020000 => b"character special file",
        0o010000 => b"fifo",
        _ => b"weird file",
    }
}

pub(crate) fn format_mode_string(mode: u32) -> [u8; 10] {
    let mut s = [b'-'; 10];
    s[0] = match mode & 0o170000 {
        0o140000 => b's',
        0o120000 => b'l',
        0o060000 => b'b',
        0o040000 => b'd',
        0o020000 => b'c',
        0o010000 => b'p',
        _ => b'-',
    };
    s[1] = if (mode & 0o400) != 0 { b'r' } else { b'-' };
    s[2] = if (mode & 0o200) != 0 { b'w' } else { b'-' };
    s[3] = match ((mode & 0o100) != 0, (mode & 0o4000) != 0) {
        (true, true) => b's',
        (false, true) => b'S',
        (true, false) => b'x',
        (false, false) => b'-',
    };
    s[4] = if (mode & 0o040) != 0 { b'r' } else { b'-' };
    s[5] = if (mode & 0o020) != 0 { b'w' } else { b'-' };
    s[6] = match ((mode & 0o010) != 0, (mode & 0o2000) != 0) {
        (true, true) => b's',
        (false, true) => b'S',
        (true, false) => b'x',
        (false, false) => b'-',
    };
    s[7] = if (mode & 0o004) != 0 { b'r' } else { b'-' };
    s[8] = if (mode & 0o002) != 0 { b'w' } else { b'-' };
    s[9] = match ((mode & 0o001) != 0, (mode & 0o1000) != 0) {
        (true, true) => b't',
        (false, true) => b'T',
        (true, false) => b'x',
        (false, false) => b'-',
    };
    s
}

fn format_human_time(sec: i64, nsec: i64) -> Vec<u8> {
    let (year, month, day, hour, min, sec_s) = unix_to_ymd_hms_utc(sec);
    let ns = u32::try_from(nsec).unwrap_or(0).min(999_999_999);
    format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec_s:02}.{ns:09} +0000",
    )
    .into_bytes()
}

fn fstype_name(f_type: u64) -> &'static [u8] {
    match f_type {
        0x794c_7630 => b"overlayfs",
        0xef53 => b"ext2/ext3",
        0x0102_1994 => b"tmpfs",
        0x9fa0 => b"proc",
        0x6265_6572 => b"sysfs",
        0x1cd1 => b"devpts",
        0x5265_4973 => b"reiserfs",
        0x5846_5342 => b"xfs",
        0x9123_683e => b"btrfs",
        _ => b"unknown",
    }
}

fn unescape_printf(fmt: &[u8], program_name: &[u8], sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::with_capacity(fmt.len());
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'\\' {
            if i + 1 >= fmt.len() {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"warning: backslash at end of format"),
                );
                out.push(b'\\');
                break;
            }
            i += 1;
            match fmt[i] {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'e' => out.push(0x1b),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'v' => out.push(0x0b),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'x' => {
                    let mut v = 0u8;
                    let mut cnt = 0;
                    while cnt < 2 && i + 1 < fmt.len() && fmt[i + 1].is_ascii_hexdigit() {
                        i += 1;
                        let d = match fmt[i] {
                            b'0'..=b'9' => fmt[i] - b'0',
                            b'a'..=b'f' => fmt[i] - b'a' + 10,
                            _ => fmt[i] - b'A' + 10,
                        };
                        v = (v << 4) | d;
                        cnt += 1;
                    }
                    if cnt > 0 {
                        out.push(v);
                    } else {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"warning: unrecognized escape '\\x'"),
                        );
                        out.push(b'x');
                    }
                }
                b'0'..=b'7' => {
                    let mut v = fmt[i] - b'0';
                    let mut cnt = 1;
                    while cnt < 3 && i + 1 < fmt.len() && (b'0'..=b'7').contains(&fmt[i + 1]) {
                        i += 1;
                        v = (v << 3) | (fmt[i] - b'0');
                        cnt += 1;
                    }
                    out.push(v);
                }
                other => {
                    let mut msg = Vec::from(b"warning: unrecognized escape '\\");
                    msg.push(other);
                    msg.push(b'\'');
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    out.push(other);
                }
            }
        } else {
            out.push(fmt[i]);
        }
        i += 1;
    }
    out
}

struct LazyQuoter<'a> {
    program_name: &'a [u8],
    locale: LocaleKind,
    sys: &'a mut dyn Sys,
    cached: Option<Option<QuotingStyle>>,
}

impl<'a> LazyQuoter<'a> {
    fn quote(&mut self, s: &[u8]) -> Vec<u8> {
        let style = match self.cached {
            Some(st) => st,
            None => {
                let st = resolve_quoting_style(self.program_name, self.locale, self.sys, false, true);
                self.cached = Some(st);
                st
            }
        };
        match style {
            Some(qs) => quote_with_style(s, qs, self.locale),
            None => s.to_vec(),
        }
    }
}

fn apply_field_padding(val: &[u8], width: usize, left_align: bool, zero_pad: bool) -> Vec<u8> {
    if val.len() >= width {
        return val.to_vec();
    }
    let pad = width - val.len();
    let mut out = Vec::with_capacity(width);
    if left_align {
        out.extend_from_slice(val);
        out.resize(width, b' ');
    } else {
        let fill = if zero_pad { b'0' } else { b' ' };
        out.resize(pad, fill);
        out.extend_from_slice(val);
    }
    out
}

fn format_epoch_sec(
    sec: i64,
    nsec: i64,
    width: usize,
    precision: Option<usize>,
    left_align: bool,
    zero_pad: bool,
    space_sign: bool,
    plus_sign: bool,
) -> Vec<u8> {
    let prec_req = precision.unwrap_or(0);
    let prec_clamped = prec_req.min(9);
    let mut divisor = 1i64;
    for _ in prec_clamped..9 {
        divisor *= 10;
    }
    let ns = nsec.clamp(0, 999_999_999);
    let mut frac = ns / divisor;
    let mut sec_adj = sec;
    let mut minus_zero = false;
    if sec < 0 && ns != 0 {
        let modulus = 1_000_000_000 / divisor;
        frac = modulus - frac - i64::from(ns % divisor != 0);
        if frac != 0 {
            sec_adj += 1;
        }
        minus_zero = sec_adj == 0 && prec_req > 0;
    }

    let neg = minus_zero || sec_adj < 0;
    let sign_bytes: &[u8] = if neg {
        b"-"
    } else if plus_sign {
        b"+"
    } else if space_sign {
        b" "
    } else {
        b""
    };
    let mag_str = if minus_zero {
        format!("0")
    } else {
        format!("{}", sec_adj.unsigned_abs())
    };
    let mut body = Vec::new();
    body.extend_from_slice(mag_str.as_bytes());
    if prec_req > 0 {
        body.push(b'.');
        let fstr = format!("{frac:0>w$}", w = prec_clamped);
        body.extend_from_slice(fstr.as_bytes());
        if prec_req > 9 {
            body.resize(body.len() + (prec_req - 9), b'0');
        }
    }

    let full_len = sign_bytes.len() + body.len();
    if full_len >= width {
        let mut out = Vec::with_capacity(full_len);
        out.extend_from_slice(sign_bytes);
        out.extend_from_slice(&body);
        return out;
    }
    let pad = width - full_len;
    let mut out = Vec::with_capacity(width);
    if left_align {
        out.extend_from_slice(sign_bytes);
        out.extend_from_slice(&body);
        out.resize(width, b' ');
    } else if zero_pad {
        out.extend_from_slice(sign_bytes);
        out.resize(out.len() + pad, b'0');
        out.extend_from_slice(&body);
    } else {
        out.resize(pad, b' ');
        out.extend_from_slice(sign_bytes);
        out.extend_from_slice(&body);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn format_file_spec(
    fmt: &[u8],
    path: &[u8],
    st: &FileStat,
    link_target: Option<&[u8]>,
    passwd_db: &[u8],
    group_db: &[u8],
    quoter: &mut LazyQuoter<'_>,
) -> Result<Vec<u8>, (Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        let dir_start = i;
        i += 1;
        let mut left_align = false;
        let mut zero_pad = false;
        let mut quoted_mod = false;
        let mut alt_hash = false;
        let mut space_sign = false;
        let mut plus_sign = false;
        while i < fmt.len() {
            match fmt[i] {
                b'-' => left_align = true,
                b'0' => zero_pad = true,
                b'#' => alt_hash = true,
                b' ' => space_sign = true,
                b'+' => plus_sign = true,
                b'\'' | b'I' => {}
                _ => break,
            }
            i += 1;
        }
        let mut width = 0usize;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            width = width.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
            i += 1;
        }
        let mut precision: Option<usize> = None;
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i].is_ascii_digit() {
                let mut p = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                    i += 1;
                }
                precision = Some(p);
            } else {
                precision = Some(9);
            }
        }
        let prefix_len = i - dir_start;
        if i >= fmt.len() || fmt[i] == b'%' {
            if prefix_len > 1 {
                let bad = if i < fmt.len() {
                    &fmt[dir_start..=i]
                } else {
                    &fmt[dir_start..]
                };
                return Err((out, bad.to_vec()));
            }
            out.push(b'%');
            if i < fmt.len() {
                i += 1;
            }
            continue;
        }
        if fmt[i] == b'Q' && fmt.get(i + 1) == Some(&b'n') {
            quoted_mod = true;
            i += 1;
        }
        let mut mod_hl: Option<u8> = None;
        if (fmt[i] == b'H' || fmt[i] == b'L')
            && fmt.get(i + 1).is_some_and(|&b| b == b'd' || b == b'r')
        {
            mod_hl = Some(fmt[i]);
            i += 1;
        }
        let spec = fmt[i];
        i += 1;
        let is_dev = matches!(st.mode & 0o170000, 0o020000 | 0o060000);
        if mod_hl.is_none() && matches!(spec, b'W' | b'X' | b'Y' | b'Z') {
            let (s, ns) = match spec {
                b'W' => match st.btime_sec {
                    Some(bs) if st.btime_nsec >= 0 => (bs, st.btime_nsec),
                    _ => (0, 0),
                },
                b'X' => (st.atime_sec, st.atime_nsec),
                b'Y' => (st.mtime_sec, st.mtime_nsec),
                _ => (st.ctime_sec, st.ctime_nsec),
            };
            out.extend_from_slice(&format_epoch_sec(
                s,
                ns,
                width,
                precision,
                left_align,
                zero_pad,
                space_sign,
                plus_sign,
            ));
            continue;
        }
        let raw: Vec<u8> = match (mod_hl, spec) {
            (Some(b'H'), b'd') => format!("{}", linux_major(st.dev)).into_bytes(),
            (Some(b'L'), b'd') => format!("{}", linux_minor(st.dev)).into_bytes(),
            (Some(b'H'), b'r') => format!("{}", if is_dev { linux_major(st.rdev) } else { 0 }).into_bytes(),
            (Some(b'L'), b'r') => format!("{}", if is_dev { linux_minor(st.rdev) } else { 0 }).into_bytes(),
            (None, b'a') => {
                let p = stat_perm_bits(st.mode);
                if alt_hash { format!("{p:#o}").into_bytes() } else { format!("{p:o}").into_bytes() }
            }
            (None, b'A') => format_mode_string(st.mode).to_vec(),
            (None, b'b') => format!("{}", st.blocks_512).into_bytes(),
            (None, b'B') => b"512".to_vec(),
            (None, b'C') => b"?".to_vec(),
            (None, b'd') => format!("{}", st.dev).into_bytes(),
            (None, b'D') => format!("{:x}", st.dev).into_bytes(),
            (None, b'f') => format!("{:x}", st.mode).into_bytes(),
            (None, b'F') => file_type_str(st.mode, st.size).to_vec(),
            (None, b'g') => format!("{}", st.gid).into_bytes(),
            (None, b'G') => lookup_group_by_gid(group_db, st.gid)
                .map(|g| g.to_vec())
                .unwrap_or_else(|| b"UNKNOWN".to_vec()),
            (None, b'h') => format!("{}", st.nlink).into_bytes(),
            (None, b'i') => format!("{}", st.ino).into_bytes(),
            (None, b'm') => b"/".to_vec(),
            (None, b'n') => {
                if quoted_mod {
                    quoter.quote(path)
                } else {
                    path.to_vec()
                }
            }
            (None, b'N') => {
                let mut v = quoter.quote(path);
                if let Some(tgt) = link_target {
                    v.extend_from_slice(b" -> ");
                    v.extend_from_slice(&quoter.quote(tgt));
                }
                v
            }
            (None, b'o') => format!("{}", st.blksize).into_bytes(),
            (None, b'r') => format!("{}", st.rdev).into_bytes(),
            (None, b'R') => format!("{:x}", st.rdev).into_bytes(),
            (None, b's') => format!("{}", st.size).into_bytes(),
            (None, b't') => format!("{:x}", if is_dev { linux_major(st.rdev) } else { 0 }).into_bytes(),
            (None, b'T') => format!("{:x}", if is_dev { linux_minor(st.rdev) } else { 0 }).into_bytes(),
            (None, b'u') => format!("{}", st.uid).into_bytes(),
            (None, b'U') => lookup_passwd_by_uid(passwd_db, st.uid)
                .map(|r| r.name.to_vec())
                .unwrap_or_else(|| b"UNKNOWN".to_vec()),
            (None, b'w') => match st.btime_sec {
                Some(bs) => format_human_time(bs, st.btime_nsec),
                None => b"-".to_vec(),
            },
            (None, b'x') => format_human_time(st.atime_sec, st.atime_nsec),
            (None, b'y') => format_human_time(st.mtime_sec, st.mtime_nsec),
            (None, b'z') => format_human_time(st.ctime_sec, st.ctime_nsec),
            _ => {
                out.push(b'?');
                continue;
            }
        };
        out.extend_from_slice(&apply_field_padding(&raw, width, left_align, zero_pad));
    }
    Ok(out)
}

fn format_fs_spec(
    fmt: &[u8],
    path: &[u8],
    sfs: &StatFsInfo,
    quoter: &mut LazyQuoter<'_>,
) -> Result<Vec<u8>, (Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        let dir_start = i;
        i += 1;
        let mut quoted_mod = false;
        while i < fmt.len() && matches!(fmt[i], b'-' | b'0' | b'#' | b' ' | b'+' | b'\'' | b'I') {
            i += 1;
        }
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            i += 1;
        }
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                i += 1;
            }
        }
        let prefix_len = i - dir_start;
        if i >= fmt.len() || fmt[i] == b'%' {
            if prefix_len > 1 {
                let bad = if i < fmt.len() {
                    &fmt[dir_start..=i]
                } else {
                    &fmt[dir_start..]
                };
                return Err((out, bad.to_vec()));
            }
            out.push(b'%');
            if i < fmt.len() {
                i += 1;
            }
            continue;
        }
        if fmt[i] == b'Q' && fmt.get(i + 1) == Some(&b'n') {
            quoted_mod = true;
            i += 1;
        }
        let spec = fmt[i];
        i += 1;
        match spec {
            b'a' => out.extend_from_slice(format!("{}", sfs.bavail).as_bytes()),
            b'b' => out.extend_from_slice(format!("{}", sfs.blocks).as_bytes()),
            b'c' => out.extend_from_slice(format!("{}", sfs.files).as_bytes()),
            b'd' => out.extend_from_slice(format!("{}", sfs.ffree).as_bytes()),
            b'f' => out.extend_from_slice(format!("{}", sfs.bfree).as_bytes()),
            b'i' => out.extend_from_slice(format!("{:x}", sfs.fsid).as_bytes()),
            b'l' => out.extend_from_slice(format!("{}", sfs.namelen).as_bytes()),
            b'n' => {
                if quoted_mod {
                    out.extend_from_slice(&quoter.quote(path));
                } else {
                    out.extend_from_slice(path);
                }
            }
            b's' => out.extend_from_slice(format!("{}", sfs.bsize).as_bytes()),
            b'S' => out.extend_from_slice(format!("{}", if sfs.frsize > 0 { sfs.frsize } else { sfs.bsize }).as_bytes()),
            b't' => out.extend_from_slice(format!("{:x}", sfs.f_type).as_bytes()),
            b'T' => out.extend_from_slice(fstype_name(sfs.f_type)),
            _ => {
                out.push(b'?');
            }
        }
    }
    Ok(out)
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

    let mut follow_links = false;
    let mut fs_mode = false;
    let mut terse = false;
    let mut format_str: Option<Vec<u8>> = None;
    let mut add_newline = true;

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
                let text = format_version("stat", &["Michael Meskes"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'L' as i32 => follow_links = true,
                x if x == b'f' as i32 => fs_mode = true,
                CACHED_VAL => {
                    let raw = arg.unwrap_or_default();
                    if let Err(err) = argmatch(raw, &CACHED_ENTRIES) {
                        emit_stderr(
                            sys,
                            &format_argmatch_error(
                                program_name,
                                b"--cached",
                                raw,
                                &CACHED_ENTRIES,
                                err,
                                locale,
                            ),
                        );
                        return 1;
                    }
                }
                x if x == b'c' as i32 => {
                    format_str = Some(arg.unwrap_or_default().to_vec());
                    add_newline = true;
                }
                PRINTF_VAL => {
                    format_str = Some(unescape_printf(arg.unwrap_or_default(), program_name, sys));
                    add_newline = false;
                }
                x if x == b't' as i32 => terse = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let passwd_db = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let group_db = sys.read_file(b"/etc/group").unwrap_or_default();
    let mut out = Vec::new();
    let mut ok = true;
    let mut quoter = LazyQuoter {
        program_name,
        locale,
        sys,
        cached: None,
    };

    for &f in &parsed.operands {
        if fs_mode {
            let sfs = match quoter.sys.statfs_info(f) {
                Ok(s) => s,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot read file system information for "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(f, locale));
                    emit_stderr(quoter.sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    continue;
                }
            };
            let fmt: &[u8] = if let Some(fs) = &format_str {
                fs
            } else if terse {
                b"%Qn %i %l %t %s %S %b %f %a %c %d"
            } else {
                b"  File: %Qn\n    ID: %-8i Namelen: %-7l Type: %T\nBlock size: %-10s Fundamental block size: %S\nBlocks: Total: %-10b Free: %-10f Available: %a\nInodes: Total: %-10c Free: %d"
            };
            match format_fs_spec(fmt, f, &sfs, &mut quoter) {
                Ok(buf) => out.extend_from_slice(&buf),
                Err((partial, bad)) => {
                    out.extend_from_slice(&partial);
                    if !out.is_empty() {
                        let _ = write_stdout_checked(quoter.sys, program_name, &out, 1);
                    }
                    let mut msg = quote_locale(&bad, locale);
                    msg.extend_from_slice(b": invalid directive");
                    emit_stderr(quoter.sys, &format_error(program_name, None, &msg));
                    return 1;
                }
            }
            if add_newline || format_str.is_none() {
                out.push(b'\n');
            }
            continue;
        }

        let is_stdin = f == b"-";
        let st = if is_stdin {
            match quoter.sys.fstat_fd(0) {
                Ok(s) => s,
                Err(errno) => {
                    emit_stderr(
                        quoter.sys,
                        &format_error(program_name, Some(errno), b"cannot stat standard input"),
                    );
                    ok = false;
                    continue;
                }
            }
        } else {
            match quoter.sys.stat(f, follow_links) {
                Ok(s) => s,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot statx "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(f, locale));
                    emit_stderr(quoter.sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    continue;
                }
            }
        };
        let link_target = if !is_stdin && (st.mode & 0o170000) == 0o120000 && !follow_links {
            quoter.sys.readlink(f).ok()
        } else {
            None
        };

        let is_dev = matches!(st.mode & 0o170000, 0o020000 | 0o060000);
        let default_fmt: &[u8] = if is_dev {
            b"  File: %N\n  Size: %-10s\tBlocks: %-10b IO Block: %-6o %F\nDevice: %Hd,%Ld\tInode: %-11i Links: %-5h Device type: %Hr,%Lr\nAccess: (%04a/%10.10A)  Uid: (%5u/%8U)   Gid: (%5g/%8G)\nAccess: %x\nModify: %y\nChange: %z\n Birth: %w"
        } else {
            b"  File: %N\n  Size: %-10s\tBlocks: %-10b IO Block: %-6o %F\nDevice: %Hd,%Ld\tInode: %-11i Links: %h\nAccess: (%04a/%10.10A)  Uid: (%5u/%8U)   Gid: (%5g/%8G)\nAccess: %x\nModify: %y\nChange: %z\n Birth: %w"
        };

        let fmt: &[u8] = if let Some(fs) = &format_str {
            fs
        } else if terse {
            b"%Qn %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o"
        } else {
            default_fmt
        };
        match format_file_spec(
            fmt,
            f,
            &st,
            link_target.as_deref(),
            &passwd_db,
            &group_db,
            &mut quoter,
        ) {
            Ok(buf) => out.extend_from_slice(&buf),
            Err((partial, bad)) => {
                out.extend_from_slice(&partial);
                if !out.is_empty() {
                    let _ = write_stdout_checked(quoter.sys, program_name, &out, 1);
                }
                let mut msg = quote_locale(&bad, locale);
                msg.extend_from_slice(b": invalid directive");
                emit_stderr(quoter.sys, &format_error(program_name, None, &msg));
                return 1;
            }
        }
        if add_newline || format_str.is_none() {
            out.push(b'\n');
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(quoter.sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
