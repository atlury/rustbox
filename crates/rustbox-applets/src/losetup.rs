// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_size_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const LOOP_CLR_FD: u64 = 0x4c01;
const LOOP_SET_CAPACITY: u64 = 0x4c07;

#[derive(Clone)]
struct LoopInfo {
    devname: Vec<u8>,
    back_file: Vec<u8>,
    offset: u64,
    sizelimit: u64,
    autoclear: u64,
    partscan: u64,
    ro: u64,
    dio: u64,
    logsec: u64,
    maj_min: Vec<u8>,
    back_ino: u64,
    back_maj: u64,
    back_min: u64,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("losetup");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [options] [<loopdev>]\n",
            " {prog} [options] -f | <loopdev> <file>\n\n",
            "Set up and control loop devices.\n\n",
            "Options:\n",
            " -a, --all                     list all used devices\n",
            " -d, --detach <loopdev>...     detach one or more devices\n",
            " -D, --detach-all              detach all used devices\n",
            " -f, --find                    find first unused device\n",
            " -c, --set-capacity <loopdev>  resize the device\n",
            " -j, --associated <file>       list all devices associated with <file>\n",
            " -L, --nooverlap               avoid possible conflict between devices\n",
            "     --remove <loopdev>...     remove one or more devices\n\n",
            " -o, --offset <num>            start at offset <num> into file\n",
            "     --sizelimit <num>         device is limited to <num> bytes of the file\n",
            " -b, --sector-size <num>       set the logical sector size to <num>\n",
            " -P, --partscan                create a partitioned loop device\n",
            " -r, --read-only               set up a read-only loop device\n",
            "     --direct-io[=<on|off>]    open backing file with O_DIRECT\n",
            "     --loop-ref <string>       loop device reference\n",
            "     --show                    print device name after setup (with -f)\n\n",
            " -J, --json                    use JSON --list output format\n",
            " -l, --list                    list info about all or specified (default)\n",
            " -n, --noheadings              don't print headings for --list output\n",
            " -O, --output <cols>           specify columns to output for --list\n",
            "     --output-all              output all columns\n",
            "     --raw                     use raw --list output format\n\n",
            " -h, --help                    display this help\n",
            " -V, --version                 display version\n\n",
            "Available output columns:\n",
            "         NAME  loop device name\n",
            "    AUTOCLEAR  autoclear flag set\n",
            "    BACK-FILE  device backing file\n",
            "     BACK-INO  backing file inode number\n",
            " BACK-MAJ:MIN  backing file major:minor device number\n",
            "     BACK-MAJ  backing file major device number\n",
            "     BACK-MIN  backing file minor device number\n",
            "      MAJ:MIN  loop device major:minor number\n",
            "          MAJ  loop device major number\n",
            "          MIN  loop device minor number\n",
            "       OFFSET  offset from the beginning\n",
            "     PARTSCAN  partscan flag set\n",
            "          REF  loop device reference string\n",
            "           RO  read-only device\n",
            "    SIZELIMIT  size limit of the file in bytes\n",
            "          DIO  access backing file with direct-io\n",
            "      LOG-SEC  logical sector size in bytes\n\n",
            "For more details see losetup(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn read_sys_u64(sys: &dyn Sys, base: &[u8], file: &[u8]) -> u64 {
    let mut p = base.to_vec();
    p.push(b'/');
    p.extend_from_slice(file);
    sys.read_file(&p)
        .ok()
        .and_then(|v| {
            let trimmed = v.split(|&b| b == b'\n').next().unwrap_or(b"");
            core::str::from_utf8(trimmed).ok()?.trim().parse::<u64>().ok()
        })
        .unwrap_or(0)
}

fn read_sys_line(sys: &dyn Sys, base: &[u8], file: &[u8]) -> Vec<u8> {
    let mut p = base.to_vec();
    p.push(b'/');
    p.extend_from_slice(file);
    sys.read_file(&p)
        .map(|v| v.strip_suffix(b"\n").unwrap_or(&v).to_vec())
        .unwrap_or_default()
}

fn scan_loop_devices(sys: &dyn Sys) -> Vec<LoopInfo> {
    let mut out = Vec::new();
    let Ok(entries) = sys.read_dir(b"/sys/block") else {
        return out;
    };
    let mut names: Vec<Vec<u8>> = entries
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n.starts_with(b"loop") && n[4..].iter().all(|b| b.is_ascii_digit()))
        .collect();
    names.sort();

    for name in names {
        let mut sys_dir = b"/sys/block/".to_vec();
        sys_dir.extend_from_slice(&name);
        let back_file = read_sys_line(sys, &sys_dir, b"loop/backing_file");
        if back_file.is_empty() {
            continue;
        }
        let mut devname = b"/dev/".to_vec();
        devname.extend_from_slice(&name);
        let st = sys.stat(&back_file, true).ok();
        let (back_ino, back_maj, back_min) = match st {
            Some(s) => (s.ino, 0, 0),
            None => (0, 0, 0),
        };
        out.push(LoopInfo {
            devname,
            back_file,
            offset: read_sys_u64(sys, &sys_dir, b"loop/offset"),
            sizelimit: read_sys_u64(sys, &sys_dir, b"loop/sizelimit"),
            autoclear: read_sys_u64(sys, &sys_dir, b"loop/autoclear"),
            partscan: read_sys_u64(sys, &sys_dir, b"loop/partscan"),
            ro: read_sys_u64(sys, &sys_dir, b"ro"),
            dio: read_sys_u64(sys, &sys_dir, b"loop/dio"),
            logsec: read_sys_u64(sys, &sys_dir, b"queue/logical_block_size"),
            maj_min: read_sys_line(sys, &sys_dir, b"dev"),
            back_ino,
            back_maj,
            back_min,
        });
    }
    out
}

fn normalize_loop_devname(arg: &[u8]) -> Vec<u8> {
    if arg.contains(&b'/') {
        arg.to_vec()
    } else {
        let mut v = b"/dev/".to_vec();
        v.extend_from_slice(arg);
        v
    }
}

fn format_col_val(info: &LoopInfo, col: &[u8]) -> Vec<u8> {
    match col {
        b"NAME" => info.devname.clone(),
        b"AUTOCLEAR" => format!("{}", info.autoclear).into_bytes(),
        b"BACK-FILE" => info.back_file.clone(),
        b"BACK-INO" => format!("{}", info.back_ino).into_bytes(),
        b"BACK-MAJ:MIN" => format!("{}:{}", info.back_maj, info.back_min).into_bytes(),
        b"BACK-MAJ" => format!("{}", info.back_maj).into_bytes(),
        b"BACK-MIN" => format!("{}", info.back_min).into_bytes(),
        b"MAJ:MIN" => info.maj_min.clone(),
        b"OFFSET" => format!("{}", info.offset).into_bytes(),
        b"PARTSCAN" => format!("{}", info.partscan).into_bytes(),
        b"RO" => format!("{}", info.ro).into_bytes(),
        b"SIZELIMIT" => format!("{}", info.sizelimit).into_bytes(),
        b"DIO" => format!("{}", info.dio).into_bytes(),
        b"LOG-SEC" => format!("{}", info.logsec).into_bytes(),
        _ => Vec::new(),
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_SIZELIMIT: i32 = 256;
    const OPT_SHOW: i32 = 257;
    const OPT_RAW: i32 = 258;
    const OPT_REF: i32 = 259;
    const OPT_DIO: i32 = 260;
    const OPT_OUTPUT_ALL: i32 = 261;
    const OPT_REMOVE: i32 = 262;

    let specs = [
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "set-capacity", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "detach", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "detach-all", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
        OptSpec { long: "find", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "nooverlap", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "associated", short: Some(b'j'), arg_kind: OptArgKind::Required, val: b'j' as i32 },
        OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
        OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "sector-size", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
        OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "offset", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
        OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: OPT_OUTPUT_ALL },
        OptSpec { long: "sizelimit", short: None, arg_kind: OptArgKind::Required, val: OPT_SIZELIMIT },
        OptSpec { long: "partscan", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
        OptSpec { long: "read-only", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "direct-io", short: None, arg_kind: OptArgKind::Optional, val: OPT_DIO },
        OptSpec { long: "raw", short: None, arg_kind: OptArgKind::None, val: OPT_RAW },
        OptSpec { long: "loop-ref", short: None, arg_kind: OptArgKind::Required, val: OPT_REF },
        OptSpec { long: "show", short: None, arg_kind: OptArgKind::None, val: OPT_SHOW },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "remove", short: None, arg_kind: OptArgKind::None, val: OPT_REMOVE },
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

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Act {
        None,
        Show,
        Detach,
        DetachAll,
        FindFree,
        SetCapacity,
        Remove,
    }

    let mut act = Act::None;
    let mut list = false;
    let mut no_headings = false;
    let mut json = false;
    let mut raw = false;
    let mut assoc_file: Option<Vec<u8>> = None;
    let mut cols: Vec<Vec<u8>> = Vec::new();
    let mut offset: u64 = 0;
    let mut sizelimit: u64 = 0;
    let mut block_size: u32 = 0;
    let mut partscan = false;
    let mut read_only = false;
    let mut show_dev = false;
    let mut nooverlap = false;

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
                } else if v == b'a' as i32 {
                    act = Act::Show;
                } else if v == b'd' as i32 {
                    act = Act::Detach;
                } else if v == b'D' as i32 {
                    act = Act::DetachAll;
                } else if v == b'f' as i32 {
                    act = Act::FindFree;
                } else if v == b'L' as i32 {
                    nooverlap = true;
                } else if v == b'c' as i32 {
                    act = Act::SetCapacity;
                } else if v == OPT_REMOVE {
                    act = Act::Remove;
                } else if v == b'j' as i32 {
                    act = Act::Show;
                    assoc_file = arg.map(|a| a.to_vec());
                } else if v == b'l' as i32 {
                    list = true;
                } else if v == b'n' as i32 {
                    no_headings = true;
                } else if v == b'J' as i32 {
                    if raw {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"json", b"raw"));
                        return 1;
                    }
                    json = true;
                } else if v == OPT_RAW {
                    if json {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"json", b"raw"));
                        return 1;
                    }
                    raw = true;
                } else if v == b'O' as i32 {
                    list = true;
                    for p in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        if !p.is_empty() {
                            cols.push(p.to_vec());
                        }
                    }
                } else if v == b'P' as i32 {
                    partscan = true;
                } else if v == b'r' as i32 {
                    read_only = true;
                } else if v == OPT_SHOW {
                    show_dev = true;
                } else if v == b'o' as i32 {
                    match parse_ul_size_or_err(program_name, arg.as_deref().unwrap_or(b""), b"failed to parse offset") {
                        Ok(n) => offset = n,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == OPT_SIZELIMIT {
                    match parse_ul_size_or_err(program_name, arg.as_deref().unwrap_or(b""), b"failed to parse size") {
                        Ok(n) => sizelimit = n,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b'b' as i32 {
                    match parse_ul_size_or_err(program_name, arg.as_deref().unwrap_or(b""), b"failed to parse size") {
                        Ok(n) => block_size = n.min(u32::MAX as u64) as u32,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                }
            }
        }
    }

    let find_free_loopdev = |sys: &mut dyn Sys| -> Option<Vec<u8>> {
        if let Ok(idx) = sys.loop_ctl_get_free() {
            if idx >= 0 {
                return Some(format!("/dev/loop{idx}").into_bytes());
            }
        }
        for i in 0..256u32 {
            let p = format!("/sys/block/loop{i}/loop/backing_file");
            if sys.stat(p.as_bytes(), true).is_err() {
                return Some(format!("/dev/loop{i}").into_bytes());
            }
        }
        None
    };

    let check_nooverlap = |sys: &dyn Sys,
                           file: &[u8],
                           allow_reuse: bool|
     -> Result<Option<Vec<u8>>, &'static [u8]> {
        if !nooverlap {
            return Ok(None);
        }
        let target_st = sys.stat(file, true).ok();
        let target_end = if sizelimit > 0 {
            offset.saturating_add(sizelimit)
        } else {
            u64::MAX
        };
        for d in scan_loop_devices(sys) {
            let same_file = if let Some(tst) = target_st {
                let d_maj = (tst.dev >> 8) & 0xfff;
                let d_min = (tst.dev & 0xff) | ((tst.dev >> 12) & 0xffff_ff00);
                (d.back_ino != 0 && d.back_ino == tst.ino && d.back_maj == d_maj && d.back_min == d_min)
                    || sys
                        .stat(&d.back_file, true)
                        .is_ok_and(|dst| dst.dev == tst.dev && dst.ino == tst.ino)
                    || d.back_file.as_slice() == file
            } else {
                d.back_file.as_slice() == file
            };
            if !same_file {
                continue;
            }
            let d_end = if d.sizelimit > 0 {
                d.offset.saturating_add(d.sizelimit)
            } else {
                u64::MAX
            };
            let overlaps = offset < d_end && d.offset < target_end;
            if !overlaps {
                continue;
            }
            let exact = d.offset == offset && d.sizelimit == sizelimit;
            let ro_compat = d.ro == 0 || read_only;
            if allow_reuse && exact && ro_compat {
                return Ok(Some(d.devname));
            }
            return Err(b"overlapping loop device exists");
        }
        Ok(None)
    };

    if list && act == Act::None && parsed.operands.is_empty() {
        act = Act::Show;
    }
    if act == Act::None && parsed.operands.is_empty() {
        act = Act::Show;
        list = true;
    }

    if act == Act::None && parsed.operands.len() == 2 {
        let dev = normalize_loop_devname(parsed.operands[0]);
        let file = parsed.operands[1];
        if let Err(msg_txt) = check_nooverlap(sys, file, false) {
            let mut msg = file.to_vec();
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(msg_txt);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            return 1;
        }
        if let Err(e) = sys.loop_attach_file(&dev, file, read_only, offset, sizelimit, block_size, partscan, false) {
            let mut msg = file.to_vec();
            msg.extend_from_slice(b": failed to set up loop device");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
            return 1;
        }
        if show_dev {
            let mut out = dev;
            out.push(b'\n');
            if write_stdout_checked(sys, program_name, &out, 1).is_err() {
                return 1;
            }
        }
        return 0;
    }

    match act {
        Act::Detach | Act::Remove => {
            if parsed.operands.is_empty() {
                emit_stderr(sys, &format_ul_warnx(program_name, b"no loop device specified"));
                return 1;
            }
            let mut rc = 0;
            for op in &parsed.operands {
                let dev = normalize_loop_devname(op);
                let res = match sys.open_ro_flags(&dev, false) {
                    Ok(fd) => {
                        let r = sys.ioctl_val(fd, LOOP_CLR_FD, 0);
                        let _ = sys.close_fd(fd);
                        r.map(|_| ())
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = res {
                    let mut msg = dev.clone();
                    msg.extend_from_slice(b": detach failed");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    rc = 1;
                }
            }
            return rc;
        }
        Act::DetachAll => {
            for info in scan_loop_devices(sys) {
                if let Ok(fd) = sys.open_ro_flags(&info.devname, false) {
                    let _ = sys.ioctl_val(fd, LOOP_CLR_FD, 0);
                    let _ = sys.close_fd(fd);
                }
            }
            return 0;
        }
        Act::SetCapacity => {
            let Some(op) = parsed.operands.first() else {
                emit_stderr(sys, &format_ul_warnx(program_name, b"no loop device specified"));
                return 1;
            };
            let dev = normalize_loop_devname(op);
            match sys.open_ro_flags(&dev, false) {
                Ok(fd) => {
                    let r = sys.ioctl_val(fd, LOOP_SET_CAPACITY, 0);
                    let _ = sys.close_fd(fd);
                    if let Err(e) = r {
                        let mut msg = dev;
                        msg.extend_from_slice(b": set capacity failed");
                        emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                        return 1;
                    }
                }
                Err(e) => {
                    let mut msg = dev;
                    msg.extend_from_slice(b": open failed");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    return 1;
                }
            }
            return 0;
        }
        Act::FindFree => {
            if let Some(file) = parsed.operands.first() {
                match check_nooverlap(sys, file, true) {
                    Ok(Some(reused_dev)) => {
                        if show_dev {
                            let mut out = reused_dev;
                            out.push(b'\n');
                            return if write_stdout_checked(sys, program_name, &out, 1).is_ok() {
                                0
                            } else {
                                1
                            };
                        }
                        return 0;
                    }
                    Ok(None) => {}
                    Err(msg_txt) => {
                        let mut msg = file.to_vec();
                        msg.extend_from_slice(b": ");
                        msg.extend_from_slice(msg_txt);
                        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                        return 1;
                    }
                }
            }
            let Some(dev) = find_free_loopdev(sys) else {
                emit_stderr(sys, &format_ul_warnx(program_name, b"no free loop devices"));
                return 1;
            };
            if let Some(file) = parsed.operands.first() {
                if let Err(e) = sys.loop_attach_file(&dev, file, read_only, offset, sizelimit, block_size, partscan, false) {
                    let mut msg = file.to_vec();
                    msg.extend_from_slice(b": failed to set up loop device");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    return 1;
                }
                if show_dev {
                    let mut out = dev;
                    out.push(b'\n');
                    return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
                }
                return 0;
            }
            let mut d = dev;
            d.push(b'\n');
            return if write_stdout_checked(sys, program_name, &d, 1).is_ok() { 0 } else { 1 };
        }
        Act::Show | Act::None => {
            if cols.is_empty() {
                cols = [
                    b"NAME".as_slice(),
                    b"SIZELIMIT",
                    b"OFFSET",
                    b"AUTOCLEAR",
                    b"RO",
                    b"BACK-FILE",
                    b"DIO",
                    b"LOG-SEC",
                ]
                    .iter()
                    .map(|c| c.to_vec())
                    .collect();
            }
            let mut devs = scan_loop_devices(sys);
            if let Some(ref f) = assoc_file {
                devs.retain(|d| &d.back_file == f);
            }
            if devs.is_empty() {
                return 0;
            }
            let mut out = Vec::new();
            if list {
                if !no_headings && !json {
                    for (idx, c) in cols.iter().enumerate() {
                        if idx > 0 {
                            out.push(b' ');
                        }
                        out.extend_from_slice(c);
                    }
                    out.push(b'\n');
                }
                for d in &devs {
                    for (idx, c) in cols.iter().enumerate() {
                        if idx > 0 {
                            out.push(b' ');
                        }
                        out.extend_from_slice(&format_col_val(d, c));
                    }
                    out.push(b'\n');
                }
            } else {
                for d in &devs {
                    let line = format!(
                        "{}: [{}]:{} ({})\n",
                        core::str::from_utf8(&d.devname).unwrap_or(""),
                        core::str::from_utf8(&d.maj_min).unwrap_or(""),
                        d.back_ino,
                        core::str::from_utf8(&d.back_file).unwrap_or("")
                    );
                    out.extend_from_slice(line.as_bytes());
                }
            }
            return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn losetup_find_show_and_explicit_attach() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/disk.img".to_vec(), vec![0u8; 4096]);
        sys.next_free_loop = Some(3);
        assert_eq!(run(b"losetup", &[b"-f", b"--show", b"/tmp/disk.img"], &mut sys), 0);
        assert_eq!(sys.stdout, b"/dev/loop3\n");
        assert_eq!(sys.attached_loops.len(), 1);
        assert_eq!(sys.attached_loops[0].0, b"/dev/loop3");
        assert_eq!(sys.attached_loops[0].1, b"/tmp/disk.img");

        sys.stdout.clear();
        assert_eq!(
            run(b"losetup", &[b"-r", b"-o", b"512", b"--sizelimit", b"1024", b"/dev/loop4", b"/tmp/disk.img"], &mut sys),
            0
        );
        assert_eq!(sys.attached_loops.len(), 2);
        assert_eq!(sys.attached_loops[1], (b"/dev/loop4".to_vec(), b"/tmp/disk.img".to_vec(), true, 512, 1024));
    }
}
