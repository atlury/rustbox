// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err, scols_column_width,
};
use rustbox_sys::{Sys, WatchdogDevInfo};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const WD_FLAGS: [(u32, &str, &str); 12] = [
    (0x0001, "OVERHEAT", "Reset due to CPU overheat"),
    (0x0002, "FANFAULT", "Reset due to fan failure"),
    (0x0004, "EXTERN1", "External relay 1"),
    (0x0008, "EXTERN2", "External relay 2"),
    (0x0010, "POWERUNDER", "Power bad/power fault"),
    (0x0020, "CARDRESET", "Card previously reset the CPU"),
    (0x0040, "POWEROVER", "Power over voltage"),
    (0x0080, "SETTIMEOUT", "Set timeout (in seconds)"),
    (0x0100, "MAGICCLOSE", "Supports magic close char"),
    (0x0200, "PRETIMEOUT", "Pretimeout (in seconds), get/set"),
    (0x0400, "ALARMONLY", "Watchdog triggers a management or other alarm not a reboot"),
    (0x8000, "KEEPALIVEPING", "Keep alive ping reply"),
];

fn disarm_and_close_watchdog(
    sys: &mut dyn Sys,
    prog: &[u8],
    fd: i32,
    dev_str: &str,
    opened_writable: bool,
) -> bool {
    let mut disarmed_ok = true;
    if opened_writable {
        let mut last_err = 0i32;
        let mut wrote = false;
        for _ in 0..10 {
            match sys.write_fd(fd, b"V") {
                Ok(()) => {
                    wrote = true;
                    break;
                }
                Err(4) | Err(11) => continue,
                Err(e) => {
                    last_err = e;
                    break;
                }
            }
        }
        if !wrote {
            let m = format!(
                "{dev_str}: write failed (watchdog may remain armed and reboot the system)"
            );
            emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), last_err));
            disarmed_ok = false;
        }
    }
    if let Err(e) = sys.close_fd(fd) {
        let m = format!("{dev_str}: close failed");
        emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
        disarmed_ok = false;
    }
    disarmed_ok
}

#[derive(Clone, Copy)]
enum Col {
    Flag,
    Desc,
    Status,
    BStatus,
    Device,
}

impl Col {
    fn header(self) -> &'static str {
        match self {
            Self::Flag => "FLAG",
            Self::Desc => "DESCRIPTION",
            Self::Status => "STATUS",
            Self::BStatus => "BOOT-STATUS",
            Self::Device => "DEVICE",
        }
    }

    fn from_name(name: &[u8]) -> Option<Self> {
        if name.eq_ignore_ascii_case(b"FLAG") {
            Some(Self::Flag)
        } else if name.eq_ignore_ascii_case(b"DESCRIPTION") {
            Some(Self::Desc)
        } else if name.eq_ignore_ascii_case(b"STATUS") {
            Some(Self::Status)
        } else if name.eq_ignore_ascii_case(b"BOOT-STATUS")
            || name.eq_ignore_ascii_case(b"BSTATUS")
        {
            Some(Self::BStatus)
        } else if name.eq_ignore_ascii_case(b"DEVICE") {
            Some(Self::Device)
        } else {
            None
        }
    }
}

fn get_default_device(sys: &dyn Sys) -> Option<&'static [u8]> {
    if sys.stat(b"/dev/watchdog0", true).is_ok() {
        Some(b"/dev/watchdog0")
    } else if sys.stat(b"/dev/watchdog", true).is_ok() {
        Some(b"/dev/watchdog")
    } else {
        None
    }
}

fn format_help(prog: &[u8], sys: &dyn Sys) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    let dflt_line = match get_default_device(sys) {
        Some(d) => format!("The default device is {}.\n", String::from_utf8_lossy(d)),
        None => String::from("No default device is available.\n"),
    };
    format!(
        "\nUsage:\n {p} [options] [<device> ...]\n\nShow the status of the hardware watchdog.\n\nOptions:\n -f, --flags <list>     print selected flags only\n -F, --noflags          don't print information about flags\n -I, --noident          don't print watchdog identity information\n -n, --noheadings       don't print headings for flags table\n -O, --oneline          print all information on one line\n -o, --output <list>    output columns of the flags\n -p, --setpretimeout <sec> set watchdog pre-timeout\n -g, --setpregovernor <name> set pre-timeout governor\n -r, --raw              use raw output format for flags table\n -T, --notimeouts       don't print watchdog timeouts\n -s, --settimeout <sec> set watchdog timeout\n -x, --flags-only       print only flags table (same as -I -T)\n\n -h, --help             display this help\n -V, --version          display version\n\n{dflt_line}\nAvailable output columns:\n          FLAG  flag name\n   DESCRIPTION  flag description\n        STATUS  flag status\n   BOOT-STATUS  flag boot status\n        DEVICE  watchdog device name\n\nFor more details see wdctl(8).\n"
    )
    .into_bytes()
}

fn parse_columns(prog: &[u8], list: &[u8]) -> Result<Vec<Col>, Vec<u8>> {
    if list.is_empty() {
        return Err(format_ul_warnx(prog, b"unknown column: "));
    }
    let mut cols = Vec::new();
    let mut start = 0usize;
    while start <= list.len() {
        let rest = &list[start..];
        let comma = rest.iter().position(|&b| b == b',');
        let tok = match comma {
            Some(c) => &rest[..c],
            None => rest,
        };
        if tok.is_empty() {
            let mut m = b"unknown column: ".to_vec();
            m.extend_from_slice(rest);
            return Err(format_ul_warnx(prog, &m));
        }
        let Some(col) = Col::from_name(tok) else {
            let mut m = b"unknown column: ".to_vec();
            m.extend_from_slice(rest);
            return Err(format_ul_warnx(prog, &m));
        };
        cols.push(col);
        match comma {
            Some(c) => start += c + 1,
            None => break,
        }
    }
    Ok(cols)
}

fn flag_mask_from_list(prog: &[u8], list: &[u8]) -> Result<u32, Vec<u8>> {
    let mut mask = 0u32;
    for part in list.split(|&b| b == b',') {
        let mut found = false;
        for &(bit, name, _) in &WD_FLAGS {
            if part.eq_ignore_ascii_case(name.as_bytes()) {
                mask |= bit;
                found = true;
            }
        }
        if !found {
            let mut m = b"unknown flag: ".to_vec();
            m.extend_from_slice(part);
            return Err(format_ul_warnx(prog, &m));
        }
    }
    Ok(mask)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let specs = [
        OptSpec { long: "flags", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
        OptSpec { long: "noflags", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
        OptSpec { long: "noident", short: Some(b'I'), arg_kind: OptArgKind::None, val: b'I' as i32 },
        OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "oneline", short: Some(b'O'), arg_kind: OptArgKind::None, val: b'O' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "setpretimeout", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "setpregovernor", short: Some(b'g'), arg_kind: OptArgKind::Required, val: b'g' as i32 },
        OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "settimeout", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "notimeouts", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
        OptSpec { long: "flags-only", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut flag_filter: Option<u32> = None;
    let mut no_flags = false;
    let mut no_ident = false;
    let mut no_headings = false;
    let mut oneline = false;
    let mut raw = false;
    let mut no_timeouts = false;
    let mut flags_only = false;
    let mut set_timeout: Option<i32> = None;
    let mut set_pretimeout: Option<i32> = None;
    let mut set_pregovernor: Option<&[u8]> = None;
    let mut columns = vec![Col::Flag, Col::Desc, Col::Status, Col::BStatus];
    let positionals = parsed.operands;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog, sys);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => return emit_out(sys, prog, &format_ul_version(prog)),
            OptEvent::Option { val, arg } => match val as u8 {
                b'f' => {
                    if let Some(v) = arg {
                        match flag_mask_from_list(prog, v) {
                            Ok(m) => flag_filter = Some(m),
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                b'F' => no_flags = true,
                b'I' => no_ident = true,
                b'n' => no_headings = true,
                b'O' => oneline = true,
                b'o' => {
                    if let Some(v) = arg {
                        match parse_columns(prog, v) {
                            Ok(c) => columns = c,
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                b'p' => {
                    if let Some(v) = arg {
                        match parse_ul_s32_or_err(prog, v, b"failed to parse pretimeout") {
                            Ok(n) => set_pretimeout = Some(n),
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                b'g' => set_pregovernor = arg,
                b'r' => raw = true,
                b's' => {
                    if let Some(v) = arg {
                        match parse_ul_s32_or_err(prog, v, b"failed to parse timeout") {
                            Ok(n) => set_timeout = Some(n),
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                b'T' => no_timeouts = true,
                b'x' => flags_only = true,
                b'h' => {
                    let h = format_help(prog, sys);
                    return emit_out(sys, prog, &h);
                }
                b'V' => return emit_out(sys, prog, &format_ul_version(prog)),
                _ => {}
            },
        }
    }

    let devices: Vec<&[u8]> = if positionals.is_empty() {
        let Some(dflt) = get_default_device(sys) else {
            emit_stderr(sys, &format_ul_warn(prog, b"No default device is available.", 2));
            return 1;
        };
        alloc::vec![dflt]
    } else {
        positionals
    };

    let mut out = Vec::new();
    let mut rc = 0;
    let need_write = set_timeout.is_some() || set_pretimeout.is_some();

    for (idx, &device) in devices.iter().enumerate() {
        if idx > 0 {
            out.push(b'\n');
        }
        let dev_str = String::from_utf8_lossy(device);
        if let Some(gov) = set_pregovernor {
            let base = device.rsplit(|&b| b == b'/').next().unwrap_or(device);
            let gov_path = format!("/sys/class/watchdog/{}/pretimeout_governor", String::from_utf8_lossy(base));
            match sys.open_wr_only_existing(gov_path.as_bytes()) {
                Ok(gfd) => {
                    let wr = sys.write_fd(gfd, gov);
                    let cl = sys.close_fd(gfd);
                    if let Err(e) = wr.and(cl) {
                        emit_stderr(sys, &format_ul_warn(prog, b"cannot set pretimeout governor", e));
                        rc = 1;
                        continue;
                    }
                }
                Err(e) => {
                    emit_stderr(sys, &format_ul_warn(prog, b"cannot set pretimeout governor", e));
                    rc = 1;
                    continue;
                }
            }
        }
        let (fd, opened_writable) = match sys.open_wr_only_existing(device) {
            Ok(f) => (f, true),
            Err(13) | Err(1) if !need_write => match sys.open_file_read(device) {
                Ok(f) => (f, false),
                Err(e) => {
                    let m = format!("cannot read information about {dev_str}");
                    emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                    rc = 1;
                    continue;
                }
            },
            Err(e) => {
                let m = format!("cannot read information about {dev_str}");
                emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                rc = 1;
                continue;
            }
        };

        if let Some(t) = set_timeout {
            if let Err(e) = sys.wdctl_set_timeout(fd, t) {
                let _ = disarm_and_close_watchdog(sys, prog, fd, &dev_str, opened_writable);
                emit_stderr(sys, &format_ul_warn(prog, b"cannot set timeout", e));
                rc = 1;
                continue;
            }
        }
        if let Some(pt) = set_pretimeout {
            if let Err(e) = sys.wdctl_set_pretimeout(fd, pt) {
                let _ = disarm_and_close_watchdog(sys, prog, fd, &dev_str, opened_writable);
                emit_stderr(sys, &format_ul_warn(prog, b"cannot set pretimeout", e));
                rc = 1;
                continue;
            }
        }

        let info = match sys.wdctl_read_info(fd) {
            Ok(i) => i,
            Err((_, e)) => {
                let m = format!("{dev_str}: failed to get information about watchdog");
                emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                rc = 1;
                WatchdogDevInfo::default()
            }
        };
        if !disarm_and_close_watchdog(sys, prog, fd, &dev_str, opened_writable) {
            rc = 1;
        }

        let ident_len = info.identity.iter().position(|&b| b == 0).unwrap_or(32);
        let ident_str = String::from_utf8_lossy(&info.identity[..ident_len]);

        if !flags_only {
            if !no_ident {
                out.extend_from_slice(format!("{:<15}{}\n", "Device:", dev_str).as_bytes());
                out.extend_from_slice(
                    format!(
                        "{:<15}{} [version {}]\n",
                        "Identity:", ident_str, info.firmware_version
                    )
                    .as_bytes(),
                );
            }
            if !no_timeouts {
                if let Some(t) = info.timeout {
                    out.extend_from_slice(
                        format!("{:<15}{} seconds\n", "Timeout:", t).as_bytes(),
                    );
                }
                if let Some(pt) = info.pretimeout {
                    out.extend_from_slice(
                        format!("{:<15}{} seconds\n", "Pre-timeout:", pt).as_bytes(),
                    );
                }
                if let Some(tl) = info.timeleft {
                    out.extend_from_slice(
                        format!("{:<15}{} seconds\n", "Timeleft:", tl).as_bytes(),
                    );
                }
            }
        }

        if !no_flags {
            let status = info.status.unwrap_or(0) as u32;
            let bstatus = info.bootstatus.unwrap_or(0) as u32;
            let options = info.options | status | bstatus;
            let mut rows = Vec::new();
            for &(bit, name, desc) in &WD_FLAGS {
                if let Some(mask) = flag_filter {
                    if (bit & mask) == 0 {
                        continue;
                    }
                } else if (options & bit) == 0 {
                    continue;
                }
                rows.push((name, desc, (status & bit) != 0, (bstatus & bit) != 0));
            }

            if !rows.is_empty() {
                if oneline {
                    for (ridx, r) in rows.iter().enumerate() {
                        if ridx > 0 {
                            out.push(b' ');
                        }
                        out.extend_from_slice(r.0.as_bytes());
                    }
                    out.push(b'\n');
                } else if raw {
                    if !no_headings {
                        for (i, c) in columns.iter().enumerate() {
                            if i > 0 {
                                out.push(b' ');
                            }
                            out.extend_from_slice(c.header().as_bytes());
                        }
                        out.push(b'\n');
                    }
                    for r in &rows {
                        for (i, c) in columns.iter().enumerate() {
                            if i > 0 {
                                out.push(b' ');
                            }
                            let cell = match c {
                                Col::Flag => String::from(r.0),
                                Col::Desc => String::from(r.1),
                                Col::Status => format!("{}", u8::from(r.2)),
                                Col::BStatus => format!("{}", u8::from(r.3)),
                                Col::Device => String::from(dev_str.as_ref()),
                            };
                            out.extend_from_slice(cell.as_bytes());
                        }
                        out.push(b'\n');
                    }
                } else {
                    let mut widths = vec![0usize; columns.len()];
                    for (i, c) in columns.iter().enumerate() {
                        let mut wmax = 0usize;
                        for r in &rows {
                            let w = match c {
                                Col::Flag => r.0.len(),
                                Col::Desc => r.1.len(),
                                Col::Status | Col::BStatus => 1,
                                Col::Device => dev_str.len(),
                            };
                            wmax = wmax.max(w);
                        }
                        widths[i] = scols_column_width(wmax, c.header().len(), 0, no_headings);
                    }
                    if !no_headings {
                        let mut hline = String::new();
                        for (i, c) in columns.iter().enumerate() {
                            if i > 0 {
                                hline.push(' ');
                            }
                            if i + 1 < columns.len() {
                                hline.push_str(&format!("{:<width$}", c.header(), width = widths[i]));
                            } else {
                                hline.push_str(c.header());
                            }
                        }
                        out.extend_from_slice(hline.as_bytes());
                        out.push(b'\n');
                    }
                    for r in &rows {
                        let mut line = String::new();
                        for (i, c) in columns.iter().enumerate() {
                            if i > 0 {
                                line.push(' ');
                            }
                            let cell = match c {
                                Col::Flag => String::from(r.0),
                                Col::Desc => String::from(r.1),
                                Col::Status => format!("{}", u8::from(r.2)),
                                Col::BStatus => format!("{}", u8::from(r.3)),
                                Col::Device => String::from(dev_str.as_ref()),
                            };
                            if i + 1 < columns.len() {
                                line.push_str(&format!("{:<width$}", cell, width = widths[i]));
                            } else {
                                line.push_str(&cell);
                            }
                        }
                        out.extend_from_slice(line.as_bytes());
                        out.push(b'\n');
                    }
                }
            }
        }
    }

    if !out.is_empty() {
        let wrc = emit_out(sys, prog, &out);
        if wrc != 0 {
            return wrc;
        }
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::WD_FLAGS;

    #[test]
    fn watchdog_uapi_flag_bits_match_linux_kernel() {
        assert_eq!(
            WD_FLAGS.iter().find(|&&(_, n, _)| n == "SETTIMEOUT").map(|&(b, _, _)| b),
            Some(0x0080)
        );
        assert_eq!(
            WD_FLAGS.iter().find(|&&(_, n, _)| n == "MAGICCLOSE").map(|&(b, _, _)| b),
            Some(0x0100)
        );
        assert_eq!(
            WD_FLAGS.iter().find(|&&(_, n, _)| n == "PRETIMEOUT").map(|&(b, _, _)| b),
            Some(0x0200)
        );
        assert_eq!(
            WD_FLAGS.iter().find(|&&(_, n, _)| n == "ALARMONLY").map(|&(b, _, _)| b),
            Some(0x0400)
        );
    }
}
