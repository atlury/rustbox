// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warnx, parse_ul_s64_range_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const DEFAULT_DEVICE: &[u8] = b"/dev/cdrom";
const CDROMEJECT: u64 = 0x5309;
const CDROMCLOSETRAY: u64 = 0x5319;
const CDROM_LOCKDOOR: u64 = 0x5329;
const CDROMEJECT_SW: u64 = 0x530f;
const CDROM_SELECT_DISC: u64 = 0x5323;
const CDROM_SELECT_SPEED: u64 = 0x5322;
const FDEJECT: u64 = 0x025a;

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("eject");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [options] [<device>|<mountpoint>]\n\n",
            "Eject removable media.\n\n",
            "Options:\n",
            " -a, --auto <on|off>         turn auto-eject feature on or off\n",
            " -c, --changerslot <slot>    switch discs on a CD-ROM changer\n",
            " -d, --default               display default device\n",
            " -f, --floppy                eject floppy\n",
            " -F, --force                 don't care about device type\n",
            " -i, --manualeject <on|off>  toggle manual eject protection on/off\n",
            " -m, --no-unmount            do not unmount device even if it is mounted\n",
            " -M, --no-partitions-unmount do not unmount another partitions\n",
            " -n, --noop                  don't eject, just show device found\n",
            " -p, --proc                  use /proc/mounts instead of /etc/mtab\n",
            " -q, --tape                  eject tape\n",
            " -r, --cdrom                 eject CD-ROM\n",
            " -s, --scsi                  eject SCSI device\n",
            " -t, --trayclose             close tray\n",
            " -T, --traytoggle            toggle tray\n",
            " -v, --verbose               enable verbose output\n",
            " -x, --cdspeed <speed>       set CD-ROM max speed\n",
            " -X, --listspeed             list CD-ROM available speeds\n\n",
            " -h, --help                  display this help\n",
            " -V, --version               display version\n\n",
            "By default tries -r, -s, -f, and -q in order until success.\n\n",
            "For more details see eject(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn read_mountinfo_pairs(sys: &dyn Sys) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut pairs = Vec::new();
    if let Ok(data) = sys.read_file(b"/proc/self/mountinfo") {
        for line in data.split(|&b| b == b'\n') {
            let cols: Vec<&[u8]> = line
                .split(|&b| b == b' ' || b == b'\t' || b == b'\r')
                .filter(|s| !s.is_empty())
                .collect();
            if cols.len() < 7 {
                continue;
            }
            let target = rustbox_core::util_linux::decode_fstab_octal(cols[4]);
            if let Some(sep) = cols.iter().position(|&c| c == b"-") {
                if sep + 2 < cols.len() {
                    let source = rustbox_core::util_linux::decode_fstab_octal(cols[sep + 2]);
                    pairs.push((source, target));
                }
            }
        }
        if !pairs.is_empty() {
            return pairs;
        }
    }
    if let Ok(data) = sys.read_file(b"/proc/mounts") {
        for line in data.split(|&b| b == b'\n') {
            let mut fields = line.split(|&b| b == b' ' || b == b'\t').filter(|s| !s.is_empty());
            let Some(src) = fields.next() else { continue };
            let Some(mnt) = fields.next() else { continue };
            pairs.push((
                rustbox_core::util_linux::decode_fstab_octal(src),
                rustbox_core::util_linux::decode_fstab_octal(mnt),
            ));
        }
    }
    pairs
}

fn find_mount_source(sys: &dyn Sys, target: &[u8]) -> Option<Vec<u8>> {
    for (src, mnt) in read_mountinfo_pairs(sys) {
        if mnt == target || src == target {
            return Some(src);
        }
    }
    if let Ok(data) = sys.read_file(b"/etc/fstab") {
        for ent in rustbox_core::util_linux::parse_fstab_entries(&data) {
            if ent.mountpoint == target || ent.spec == target {
                return Some(ent.spec);
            }
        }
    }
    None
}

fn is_partition_of(src: &[u8], dev: &[u8]) -> bool {
    let Some(rest) = src.strip_prefix(dev) else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    if rest.iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    rest.starts_with(b"p")
        && rest.len() > 1
        && rest[1..].iter().all(|b| b.is_ascii_digit())
}

fn find_mountpoints_for_device(
    sys: &dyn Sys,
    dev: &[u8],
    dev_rdev: u64,
    include_partitions: bool,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (src, mnt) in read_mountinfo_pairs(sys) {
        let exact = src == dev
            || (dev_rdev != 0
                && sys.stat(&src, true).is_ok_and(|s| {
                    (s.mode & 0o170000) == 0o060000 && s.rdev == dev_rdev
                }));
        let part = include_partitions && is_partition_of(&src, dev);
        if exact || part {
            out.push(mnt);
        }
    }
    out
}

fn resolve_device_name(sys: &dyn Sys, raw: &[u8]) -> Vec<u8> {
    let stripped = raw.strip_suffix(b"/").unwrap_or(raw);
    if sys.stat(stripped, true).is_ok() {
        return stripped.to_vec();
    }
    if !stripped.contains(&b'/') {
        let mut dev = b"/dev/".to_vec();
        dev.extend_from_slice(stripped);
        if sys.stat(&dev, true).is_ok() {
            return dev;
        }
        let mut media = b"/media/".to_vec();
        media.extend_from_slice(stripped);
        if let Some(src) = find_mount_source(sys, &media) {
            return src;
        }
    }
    if let Some(src) = find_mount_source(sys, stripped) {
        return src;
    }
    stripped.to_vec()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let specs = [
        OptSpec { long: "auto", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
        OptSpec { long: "changerslot", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "default", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "floppy", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "force", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
        OptSpec { long: "manualeject", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
        OptSpec { long: "no-unmount", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
        OptSpec { long: "no-partitions-unmount", short: Some(b'M'), arg_kind: OptArgKind::None, val: b'M' as i32 },
        OptSpec { long: "noop", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "proc", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
        OptSpec { long: "tape", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "cdrom", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "scsi", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "trayclose", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
        OptSpec { long: "traytoggle", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "cdspeed", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
        OptSpec { long: "listspeed", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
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

    let mut d_opt = false;
    let mut noop = false;
    let mut force = false;
    let mut no_unmount = false;
    let mut no_partitions_unmount = false;
    let mut auto_opt: Option<bool> = None;
    let mut manual_opt: Option<bool> = None;
    let mut changer_slot: Option<i64> = None;
    let mut cdspeed: Option<i64> = None;
    let mut trayclose = false;
    let mut traytoggle = false;
    let mut do_cdrom = false;
    let mut do_floppy = false;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let msg = usage(program_name);
                return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let v = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &v, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => {
                let v = *val;
                if v == b'h' as i32 {
                    let msg = usage(program_name);
                    return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'V' as i32 {
                    let vmsg = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &vmsg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'd' as i32 {
                    d_opt = true;
                } else if v == b'n' as i32 {
                    noop = true;
                } else if v == b'F' as i32 {
                    force = true;
                } else if v == b'm' as i32 {
                    no_unmount = true;
                } else if v == b'M' as i32 {
                    no_partitions_unmount = true;
                } else if v == b'a' as i32 {
                    let s = arg.as_deref().unwrap_or(b"");
                    if s == b"on" || s == b"1" || s == b"yes" || s == b"true" {
                        auto_opt = Some(true);
                    } else if s == b"off" || s == b"0" || s == b"no" || s == b"false" {
                        auto_opt = Some(false);
                    } else {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"invalid argument for --auto"));
                        return 1;
                    }
                } else if v == b'i' as i32 {
                    let s = arg.as_deref().unwrap_or(b"");
                    if s == b"on" || s == b"1" || s == b"yes" || s == b"true" {
                        manual_opt = Some(true);
                    } else if s == b"off" || s == b"0" || s == b"no" || s == b"false" {
                        manual_opt = Some(false);
                    } else {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"invalid argument for --manualeject"));
                        return 1;
                    }
                } else if v == b'c' as i32 {
                    match parse_ul_s64_range_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid argument for --changerslot", 0, i32::MAX as i64) {
                        Ok(n) => changer_slot = Some(n),
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b'x' as i32 {
                    match parse_ul_s64_range_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid argument for --cdspeed", 0, i32::MAX as i64) {
                        Ok(n) => cdspeed = Some(n),
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b't' as i32 {
                    trayclose = true;
                } else if v == b'T' as i32 {
                    traytoggle = true;
                } else if v == b'r' as i32 {
                    do_cdrom = true;
                } else if v == b'f' as i32 {
                    do_floppy = true;
                }
            }
        }
    }

    if parsed.operands.len() > 1 {
        let mut msg = format_ul_warnx(program_name, b"too many arguments");
        msg.extend_from_slice(&format_ul_try_help(program_name));
        emit_stderr(sys, &msg);
        return 1;
    }

    let short = rustbox_core::diag::short_program_name(program_name);

    if d_opt {
        let mut out = short.to_vec();
        out.extend_from_slice(b": default device: `");
        out.extend_from_slice(DEFAULT_DEVICE);
        out.extend_from_slice(b"'\n");
        return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
    }

    let target = match parsed.operands.first() {
        Some(op) => resolve_device_name(sys, op),
        None => DEFAULT_DEVICE.to_vec(),
    };

    let Ok(st) = sys.stat(&target, true) else {
        let mut msg = target.clone();
        msg.extend_from_slice(b": not found mountpoint or device with the given name");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    };
    if !force && (st.mode & 0o170000) != 0o060000 {
        let mut msg = target.clone();
        msg.extend_from_slice(b": not found mountpoint or device with the given name");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }

    if noop {
        let mut out = short.to_vec();
        out.extend_from_slice(b": device is `");
        out.extend_from_slice(&target);
        out.extend_from_slice(b"'\n");
        return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
    }

    if !no_unmount {
        let mnts = find_mountpoints_for_device(sys, &target, st.rdev, !no_partitions_unmount);
        for mnt in mnts.iter().rev() {
            if let Err(e) = sys.umount_flags(mnt, 0) {
                let mut msg = b"unmount of `".to_vec();
                msg.extend_from_slice(mnt);
                msg.extend_from_slice(b"' failed");
                emit_stderr(
                    sys,
                    &rustbox_core::util_linux::format_ul_warn(program_name, &msg, e),
                );
                return 1;
            }
        }
    }

    let fd = match sys.open_ro_flags(&target, true) {
        Ok(fd) => fd,
        Err(e) => {
            emit_stderr(sys, &rustbox_core::util_linux::format_ul_warn(program_name, b"unable to open", e));
            return 1;
        }
    };

    let rc = if let Some(en) = auto_opt {
        sys.ioctl_val(fd, CDROMEJECT_SW, if en { 1 } else { 0 }).is_ok()
    } else if let Some(en) = manual_opt {
        sys.ioctl_val(fd, CDROM_LOCKDOOR, if en { 1 } else { 0 }).is_ok()
    } else if let Some(slot) = changer_slot {
        sys.ioctl_val(fd, CDROM_SELECT_DISC, slot).is_ok()
    } else if let Some(spd) = cdspeed {
        sys.ioctl_val(fd, CDROM_SELECT_SPEED, spd).is_ok()
    } else if trayclose {
        sys.ioctl_val(fd, CDROMCLOSETRAY, 0).is_ok()
    } else if traytoggle {
        sys.ioctl_val(fd, CDROMCLOSETRAY, 0).is_ok() || sys.ioctl_val(fd, CDROMEJECT, 0).is_ok()
    } else if do_floppy && !do_cdrom {
        sys.ioctl_val(fd, FDEJECT, 0).is_ok()
    } else {
        sys.ioctl_val(fd, CDROMEJECT, 0).is_ok() || sys.ioctl_val(fd, FDEJECT, 0).is_ok()
    };

    let _ = sys.close_fd(fd);
    if !rc {
        emit_stderr(sys, &format_ul_warnx(program_name, b"unable to eject"));
        return 1;
    }
    0
}
