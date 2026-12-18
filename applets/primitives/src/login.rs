// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{string::String, vec::Vec};
use rustbox_core::passwd::{lookup_uid_in_passwd, parse_loginuid};
use rustbox_sys::primitives::Sys;

// Linux glibc utmp uses a 32-bit-compatible timeval on x86_64 and native
// longs on AArch64. Type, pid, line and user precede that ABI difference.
const RECORD: usize = if cfg!(target_arch = "aarch64") {
    400
} else {
    384
};
const UTMP: &[u8] = b"/var/run/utmp";

fn field(bytes: &[u8]) -> &[u8] {
    bytes.split(|&b| b == 0).next().unwrap_or_default()
}

pub(super) struct Record<'a> {
    pub(super) kind: i16,
    pub(super) time: i64,
    pub(super) usec: i64,
    pub(super) address: [u8; 16],
    pub(super) pid: i32,
    pub(super) line: &'a [u8],
    pub(super) user: &'a [u8],
    pub(super) host: &'a [u8],
    pub(super) id: &'a [u8],
    pub(super) termination: i16,
    pub(super) exit: i16,
}
impl Record<'_> {
    pub(super) fn user_session(&self) -> bool {
        self.kind == 7 && !self.user.trim_ascii_end().is_empty()
    }
}
pub(super) fn visit(
    input: &stream::Operand,
    live: bool,
    mut session: impl FnMut(Record<'_>),
) -> Result<(), String> {
    records(input.open()?, |r| {
        if !live || !r.user_session() || r.pid <= 0 || Sys::session_exists(r.pid)? {
            session(r);
        }
        Ok(())
    })
}

// Only EOF at a record boundary is a complete database.
pub(super) fn records(
    r: stream::Reader,
    mut session: impl FnMut(Record<'_>) -> Result<(), String>,
) -> Result<(), String> {
    let mut record = [0; RECORD];
    loop {
        let mut filled = 0;
        while filled < RECORD {
            let n = r.read(&mut record[filled..])?;
            if n == 0 {
                if filled > 0 {
                    return Err("truncated utmp record".into());
                }
                return Ok(());
            }
            filled += n;
        }
        #[cfg(target_arch = "x86_64")]
        let time = i64::from(u32::from_le_bytes(record[340..344].try_into().unwrap()));
        #[cfg(target_arch = "aarch64")]
        let time = i64::from_le_bytes(record[344..352].try_into().unwrap());
        #[cfg(target_arch = "x86_64")]
        let usec = i64::from(i32::from_le_bytes(record[344..348].try_into().unwrap()));
        #[cfg(target_arch = "aarch64")]
        let usec = i64::from_le_bytes(record[352..360].try_into().unwrap());
        let offset = if cfg!(target_arch = "aarch64") {
            360
        } else {
            348
        };
        session(Record {
            usec,
            address: record[offset..offset + 16].try_into().unwrap(),
            kind: i16::from_le_bytes([record[0], record[1]]),
            time,
            pid: i32::from_le_bytes(record[4..8].try_into().unwrap()),
            line: field(&record[8..40]),
            id: field(&record[40..44]),
            host: field(&record[76..332]),
            termination: i16::from_le_bytes([record[332], record[333]]),
            exit: i16::from_le_bytes([record[334], record[335]]),
            user: field(&record[44..76]),
        })?;
    }
}

pub fn users(args: &[&[u8]]) -> Result<(), String> {
    let parsed = options(args, &[], false, &[])?;
    if parsed.info(b"users [FILE]\nPrint sorted login names, once per active session.\n")? {
        return Ok(());
    }
    let (name, live) = match parsed.operands.as_slice() {
        [] => (UTMP, true),
        [name] => (*name, false),
        _ => return Err("users: extra operand".into()),
    };
    let file = stream::login_records(name, live)?;
    let mut names = Vec::new();
    if let Some(input) = file {
        visit(&input, live, |r| {
            let name = r.user;
            if r.user_session() {
                let end = name.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
                names.push(name[..end].to_vec());
            }
        })?;
    }
    names.sort_unstable();
    for (i, n) in names.iter().enumerate() {
        write_fd(1, n)?;
        write_fd(1, if i + 1 == names.len() { b"\n" } else { b" " })?;
    }
    Ok(())
}

fn login_file(input: &stream::Operand) -> Result<&stream::Operand, String> {
    if input.regular_size()?.is_none() {
        return Err("logname: expected a regular file".into());
    }
    Ok(input)
}

fn login_uid(input: Option<stream::Operand>) -> Result<Option<u32>, String> {
    let Some(file) = input else { return Ok(None) };
    // A short read can be a valid prefix of a different UID. Require EOF.
    let data = rustbox_sys::primitives::read_limited(login_file(&file)?.open()?, 32)
        .map_err(|e| alloc::format!("read loginuid: Linux errno {e}"))?;
    if data.trim_ascii_end() == b"4294967295" {
        return Ok(None);
    }
    parse_loginuid(&data)
        .map(Some)
        .ok_or_else(|| "logname: invalid loginuid".into())
}

pub fn logname(args: &[&[u8]]) -> Result<(), String> {
    let parsed = options(args, &[], false, &[])?;
    if parsed.info(b"logname\nPrint the login name of this session.\n")? {
        return Ok(());
    }
    if !parsed.operands.is_empty() {
        return Err("logname: extra operand".into());
    }
    let line = Sys::input_terminal();
    let (id, accounts, sessions) = stream::login_inputs(UTMP)?;
    if let Some(uid) = login_uid(id)? {
        let mut passwd = super::records::Records::new(login_file(&accounts)?.open()?);
        let mut row = Vec::new();
        while passwd.next(b'\n', &mut row)? {
            if let Some(n) = lookup_uid_in_passwd(&row, uid) {
                write_fd(1, n)?;
                return write_fd(1, b"\n");
            }
        }
    } else if let Ok(tty) = line
        && let Some(tty) = tty.strip_prefix(b"/dev/")
    {
        let mut found = None;
        visit(login_file(&sessions)?, false, |r| {
            let (line, name) = (r.line, r.user);
            if r.user_session() && tty == line && found.is_none() {
                found = Some(name.to_vec());
            }
        })?;
        if let Some(n) = found {
            write_fd(1, &n)?;
            return write_fd(1, b"\n");
        }
    }
    Err("logname: no login name".into())
}

pub fn uptime(args: &[&[u8]]) -> Result<(), String> {
    let parsed = options(args, &[], false, &[])?;
    if parsed
        .info(b"uptime [FILE]\nPrint the time, uptime, active sessions and load averages.\n")?
    {
        return Ok(());
    }
    let (db, live) = match parsed.operands.as_slice() {
        [] => (UTMP, true),
        [p] => (*p, false),
        _ => return Err("uptime: extra operand".into()),
    };
    let sys = Sys::confine(rustbox_sys::primitives::Access::NamedInputs)?;
    let (now, _) =
        Sys::wall_time().map_err(|e| alloc::format!("uptime: clock: Linux errno {e}"))?;
    let local = super::ports::local_clock(&sys, now);
    let load = Sys::named_read(b"/proc/loadavg")
        .ok()
        .and_then(|b| rustbox_core::utmp::parse_proc_loadavg(&b));
    let mut elapsed = if live {
        sys.clock_boottime_timespec().ok().map(|t| t.0)
    } else {
        None
    };
    let mut users = 0usize;
    if let Some(input) = stream::login_records(db, live)? {
        visit(&input, live, |r| {
            if !live && r.kind == 2 && r.time > 0 {
                elapsed = now.checked_sub(r.time);
            }
            if r.user_session() {
                users += 1;
            }
        })?;
    }
    let (h, m, s) = rustbox_core::utmp::hms_utc(local);
    let mut out = alloc::format!(" {h:02}:{m:02}:{s:02}  up ");
    use core::fmt::Write;
    if let Some(sec) = elapsed.filter(|s| *s >= 0) {
        let days = sec / 86400;
        if days > 0 {
            write!(out, "{days} {}, ", if days == 1 { "day" } else { "days" }).unwrap();
        }
        write!(out, "{:2}:{:02},  ", sec % 86400 / 3600, sec % 3600 / 60).unwrap();
    } else {
        out.push_str("???? days ??:??,  ");
    }
    write!(out, "{users} {}", if users == 1 { "user" } else { "users" }).unwrap();
    if let Some(load) = load {
        out.push_str(",  load average: ");
        for (i, a) in load.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            write!(out, "{}.{:02}", a / 100, a % 100).unwrap();
        }
    }
    out.push('\n');
    write_fd(1, out.as_bytes())?;
    if elapsed.is_none_or(|s| s < 0) {
        return Err("uptime: couldn't get boot time".into());
    }
    Ok(())
}
