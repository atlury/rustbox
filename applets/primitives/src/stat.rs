// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use rustbox_sys::paths::{self, Cache, Filesystem, Inode, Paths, Status, Timestamp};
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
fn format_human_time(sec: i64, nsec: i64, tz: &rustbox_core::tz_datetime::TzRule) -> Vec<u8> {
    let (gmtoff, _, _) = tz.resolve_utc(sec);
    let local_sec = sec.saturating_add(i64::from(gmtoff));
    let (year, month, day, hour, min, sec_s) = unix_to_ymd_hms_utc(local_sec);
    let ns = u32::try_from(nsec).unwrap_or(0).min(999_999_999);
    let sign = if gmtoff < 0 { '-' } else { '+' };
    let abs_min = gmtoff.unsigned_abs() / 60;
    let off_h = abs_min / 60;
    let off_m = abs_min % 60;
    format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec_s:02}.{ns:09} {sign}{off_h:02}{off_m:02}"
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
use rustbox_core::utmp::unix_to_ymd_hms_utc;
fn time(t: &Timestamp, tz: &rustbox_core::tz_datetime::TzRule) -> Vec<u8> {
    format_human_time(t.tv_sec, i64::from(t.tv_nsec), tz)
}
fn file_value(
    code: u8,
    modifier: u8,
    alt: bool,
    s: &Status,
    inode: &Inode,
    name: &[u8],
    tz: &rustbox_core::tz_datetime::TzRule,
) -> Result<Vec<u8>, String> {
    let mode = u32::from(s.stx_mode);
    let dev = paths::device(s.stx_dev_major, s.stx_dev_minor);
    let rdev = paths::device(s.stx_rdev_major, s.stx_rdev_minor);
    if modifier != 0 {
        let major = modifier == b'H';
        return Ok(match code {
            b'd' => {
                if major {
                    s.stx_dev_major
                } else {
                    s.stx_dev_minor
                }
            }
            b'r' => {
                if major {
                    s.stx_rdev_major
                } else {
                    s.stx_rdev_minor
                }
            }
            _ => return Err("stat: unsupported device specifier".into()),
        }
        .to_string()
        .into_bytes());
    }
    let n: u64 = match code {
        b'n' => return Ok(name.to_vec()),
        b'N' => {
            use rustbox_core::{locale::LocaleKind, quote::quote_shell_escape};
            let mut out = quote_shell_escape(name, LocaleKind::Posix);
            if mode & 0o170000 == 0o120000 {
                out.extend_from_slice(b" -> ");
                let link = inode
                    .target()
                    .map_err(|e| format!("stat: cannot read symlink: Linux errno {e}"))?;
                out.extend(quote_shell_escape(&link, LocaleKind::Posix));
            }
            return Ok(out);
        }
        b'a' => {
            return Ok(if alt {
                format!("0{:o}", mode & 0o7777)
            } else {
                format!("{:o}", mode & 0o7777)
            }
            .into_bytes());
        }
        b'A' => return Ok(format_mode_string(mode).to_vec()),
        b'b' => s.stx_blocks,
        b'B' => 512,
        b'd' => dev,
        b'D' => return Ok(format!("{dev:x}").into_bytes()),
        b'f' => return Ok(format!("{mode:x}").into_bytes()),
        b'F' => return Ok(file_type_str(mode, s.stx_size.min(i64::MAX as u64) as i64).to_vec()),
        b'g' => s.stx_gid.into(),
        b'u' => s.stx_uid.into(),
        b'h' => s.stx_nlink.into(),
        b'i' => s.stx_ino,
        b'o' => s.stx_blksize.into(),
        b'r' => rdev,
        b'R' => return Ok(format!("{rdev:x}").into_bytes()),
        b's' => s.stx_size,
        b't' => return Ok(format!("{:x}", s.stx_rdev_major).into_bytes()),
        b'T' => return Ok(format!("{:x}", s.stx_rdev_minor).into_bytes()),
        b'w' if s.stx_mask & 0x800 == 0 => return Ok(b"-".to_vec()),
        b'W' if s.stx_mask & 0x800 == 0 => 0,
        b'x' | b'X' | b'y' | b'Y' | b'z' | b'Z' | b'w' | b'W' => {
            let stamp = match code.to_ascii_lowercase() {
                b'x' => &s.stx_atime,
                b'y' => &s.stx_mtime,
                b'z' => &s.stx_ctime,
                _ => &s.stx_btime,
            };
            return Ok(if code.is_ascii_lowercase() {
                time(stamp, tz)
            } else {
                stamp.tv_sec.to_string().into_bytes()
            });
        }
        _ => return Err("stat: unsupported file format directive".into()),
    };
    Ok(n.to_string().into_bytes())
}
fn fs_value(code: u8, s: &Filesystem, name: &[u8]) -> Result<Vec<u8>, String> {
    let n = match code {
        b'n' => return Ok(name.to_vec()),
        b'a' => s.f_bavail,
        b'b' => s.f_blocks,
        b'c' => s.f_files,
        b'd' => s.f_ffree,
        b'f' => s.f_bfree,
        b'i' => return Ok(format!("{:x}", paths::filesystem_id(s)).into_bytes()),
        b'l' => s.f_namelen as u64,
        b's' => s.f_bsize as u64,
        b'S' => s.f_frsize as u64,
        b't' => return Ok(format!("{:x}", s.f_type).into_bytes()),
        b'T' => return Ok(fstype_name(s.f_type as u64).to_vec()),
        _ => return Err("stat: unsupported filesystem format directive".into()),
    };
    Ok(n.to_string().into_bytes())
}

fn render(
    fmt: &[u8],
    escapes: bool,
    mut value: impl FnMut(u8, u8, bool) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut s = fmt;
    while let Some((&c, rest)) = s.split_first() {
        s = rest;
        if c == b'\\' && escapes && !s.is_empty() {
            let b = s[0];
            s = &s[1..];
            if b.is_ascii_digit() && b < b'8' || b == b'x' {
                let base = if b == b'x' { 16 } else { 8 };
                let mut v = if base == 8 { b - b'0' } else { 0 };
                let mut digits = 0;
                for _ in 0..2 {
                    let Some(d) = s.first().and_then(|b| (*b as char).to_digit(base)) else {
                        break;
                    };
                    v = v.wrapping_mul(base as u8).wrapping_add(d as u8);
                    s = &s[1..];
                    digits += 1;
                }
                if base == 16 && digits == 0 {
                    return Err("stat: invalid hex escape".into());
                }
                out.push(v);
            } else {
                out.push(match b {
                    b'a' => 7,
                    b'b' => 8,
                    b'e' => 27,
                    b'f' => 12,
                    b'n' => 10,
                    b'r' => 13,
                    b't' => 9,
                    b'v' => 11,
                    b'\\' => b'\\',
                    _ => b,
                });
            }
            continue;
        }
        if c != b'%' {
            out.push(c);
            continue;
        }
        if let Some(rest) = s.strip_prefix(b"%") {
            out.push(b'%');
            s = rest;
            continue;
        }
        let mut zero = false;
        let mut left = false;
        let mut alt = false;
        while let Some((&flag, rest)) = s.split_first() {
            match flag {
                b'0' => zero = true,
                b'-' => left = true,
                b'#' => alt = true,
                _ => break,
            };
            s = rest;
        }
        let mut width = 0usize;
        while s.first().is_some_and(u8::is_ascii_digit) {
            width = width
                .checked_mul(10)
                .and_then(|n| n.checked_add((s[0] - b'0') as usize))
                .ok_or("stat: format width overflow")?;
            s = &s[1..];
        }
        let modifier = if s.first().is_some_and(|b| b"HL".contains(b)) {
            let m = s[0];
            s = &s[1..];
            m
        } else {
            0
        };
        let (&code, rest) = s.split_first().ok_or("stat: incomplete format")?;
        s = rest;
        let field = value(code, modifier, alt)?;
        let padding = width.saturating_sub(field.len());
        out.try_reserve(width.max(field.len()))
            .map_err(|_| "stat: format width too large")?;
        if !left {
            out.resize(out.len() + padding, if zero { b'0' } else { b' ' });
        }
        out.extend(field);
        if left {
            out.resize(out.len() + padding, b' ');
        }
    }
    if !escapes {
        out.push(b'\n');
    }
    Ok(out)
}

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    const PRINT: u8 = 128;
    const CACHED: u8 = 129;
    let opt = options(
        args,
        &[
            (b'L', b"dereference"),
            (b'f', b"file-system"),
            (b't', b"terse"),
            (b'c', b"format"),
            (PRINT, b"printf"),
            (CACHED, b"cached"),
        ],
        false,
        &[b'c', PRINT, CACHED],
    )?;
    if opt.info(b"stat [-Lft] [-c FORMAT|--printf=FORMAT] FILE...\n")? {
        return Ok(());
    }
    if opt.operands.is_empty() {
        return Err("stat: missing file operand".into());
    }
    let fs = opt.flags.contains(&b'f');
    let terse = opt.flags.contains(&b't');
    let mut fmt:&[u8]=match (fs,terse){
        (false,false)=>b"  File: %N\n  Size: %s\tBlocks: %b\tIO Block: %o\t%F\nDevice: %Hd,%Ld\tInode: %i\tLinks: %h\nAccess: (%04a/%A)  Uid: %u  Gid: %g\nAccess: %x\nModify: %y\nChange: %z\n Birth: %w",
        (false,true)=>b"%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o",
        (true,false)=>b"  File: %n\n    ID: %i  Type: %T\nBlock size: %s  Fundamental block size: %S\nBlocks: Total: %b  Free: %f  Available: %a\nInodes: Total: %c  Free: %d",
        (true,true)=>b"%n %i %l %t %s %S %b %f %a %c %d"
    };
    let mut escapes = false;
    let mut cache = Cache::Default;
    for &(k, v) in &opt.values {
        match k {
            CACHED => {
                cache = match v {
                    b"default" => Cache::Default,
                    b"always" => Cache::Always,
                    b"never" => Cache::Never,
                    _ => return Err("stat: invalid cache mode".into()),
                }
            }
            _ => {
                escapes = k == PRINT;
                fmt = v;
            }
        }
    }
    let tz = super::common::inherited_tz();
    let paths = Paths::confine()?;
    let mut failed = false;
    for &name in &opt.operands {
        let result = (|| {
            let target = if name == b"-" {
                b"/proc/self/fd/0".as_slice()
            } else {
                name
            };
            let pin = paths
                .pin(target, name == b"-" || fs || opt.flags.contains(&b'L'))
                .map_err(|e| format!("Linux errno {e}"))?;
            if fs {
                let st = pin.filesystem().map_err(|e| format!("Linux errno {e}"))?;
                render(fmt, escapes, |c, m, _| {
                    if m == 0 {
                        fs_value(c, &st, name)
                    } else {
                        Err("stat: invalid filesystem directive".into())
                    }
                })
            } else {
                let st = pin
                    .extended(cache)
                    .map_err(|e| format!("Linux errno {e}"))?;
                render(fmt, escapes, |c, m, alt| {
                    file_value(c, m, alt, &st, &pin, name, &tz)
                })
            }
        })();
        match result {
            Ok(bytes) => write_fd(1, &bytes)?,
            Err(e) => {
                for p in [b"stat: ".as_slice(), name, b": ", e.as_bytes(), b"\n"] {
                    write_fd(2, p)?;
                }
                failed = true;
            }
        }
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod r4_tests {
    use super::format_human_time;
    use rustbox_core::tz_datetime::TzRule;

    #[test]
    fn format_human_time_applies_local_timezone_offset() {
        // POSIX TZ `IST-5:30` means UTC+05:30.
        let tz = TzRule::from_env_or_zoneinfo(b"IST-5:30", None);
        let rendered = format_human_time(0, 123_456_789, &tz);
        assert_eq!(rendered, b"1970-01-01 05:30:00.123456789 +0530");
    }
}
