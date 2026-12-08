// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_size_or_err, parse_ul_u64_or_err, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ZramAct {
    None,
    Status,
    Create,
    FindOnly,
    Reset,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("zramctl");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [options] <device>\n",
            " {prog} -r <device> [...]\n",
            " {prog} [options] -f | <device> -s <size>\n\n",
            "Set up and control zram devices.\n\n",
            "Options:\n",
            " -a, --algorithm <alg>     compression algorithm to use\n",
            " -b, --bytes               print sizes in bytes, not in human-readable form\n",
            " -f, --find                find a free device\n",
            " -n, --noheadings          don't print headings\n",
            " -o, --output <list>       columns to use for status output\n",
            "     --output-all          output all columns\n",
            " -p, --algorithm-params <parameter>...\n",
            "                           parameters for the compression algorithm\n",
            " -r, --reset <device>...   reset the specified zram devices\n",
            "     --raw                 use raw status output format\n",
            " -s, --size <size>         device size\n",
            " -t, --streams <number>    number of compression streams\n\n",
            " -h, --help                display this help\n",
            " -V, --version             display version\n\n",
            "Arguments:\n",
            " Values for <size> may be followed by a suffix: KiB, MiB,\n",
            " GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n",
            " <alg> is the name of an algorithm; supported are:\n",
            "   lzo, lz4, lz4hc, deflate, 842, zstd\n",
            "   (List may be inaccurate, consult man page.)\n\n",
            "Available output columns:\n",
            "        NAME  zram device name\n",
            "    DISKSIZE  limit on the uncompressed amount of data\n",
            "        DATA  uncompressed size of stored data\n",
            "       COMPR  compressed size of stored data\n",
            "   ALGORITHM  the selected compression algorithm\n",
            "     STREAMS  number of concurrent compress operations\n",
            "  ZERO-PAGES  empty pages with no allocated memory\n",
            "       TOTAL  all memory including allocator fragmentation and metadata overhead\n",
            "   MEM-LIMIT  memory limit used to store compressed data\n",
            "    MEM-USED  peak memory usage to store compressed data\n",
            "    MIGRATED  number of objects migrated by compaction\n",
            "  COMP-RATIO  compression ratio: DATA/TOTAL\n",
            "  MOUNTPOINT  where the device is mounted\n\n",
            "For more details see zramctl(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn zram_sysfs_dir(dev: &[u8]) -> Option<Vec<u8>> {
    let base = dev.rsplit(|&b| b == b'/').next().unwrap_or(dev);
    if !base.starts_with(b"zram") {
        return None;
    }
    let mut p = b"/sys/block/".to_vec();
    p.extend_from_slice(base);
    Some(p)
}

fn read_sys_u64(sys: &dyn Sys, dir: &[u8], file: &[u8]) -> Option<u64> {
    let mut p = dir.to_vec();
    p.push(b'/');
    p.extend_from_slice(file);
    let raw = sys.read_file(&p).ok()?;
    let line = raw.split(|&b| b == b'\n').next().unwrap_or(b"");
    core::str::from_utf8(line).ok()?.trim().parse::<u64>().ok()
}

fn read_sys_str(sys: &dyn Sys, dir: &[u8], file: &[u8]) -> Vec<u8> {
    let mut p = dir.to_vec();
    p.push(b'/');
    p.extend_from_slice(file);
    sys.read_file(&p)
        .map(|v| v.strip_suffix(b"\n").unwrap_or(&v).to_vec())
        .unwrap_or_default()
}

fn write_sys_str(sys: &mut dyn Sys, dir: &[u8], file: &[u8], val: &[u8]) -> Result<(), i32> {
    let mut p = dir.to_vec();
    p.push(b'/');
    p.extend_from_slice(file);
    let fd = sys.open_wr_only_existing(&p)?;
    let wr = sys.write_fd(fd, val);
    let _ = sys.close_fd(fd);
    wr
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_RAW: i32 = 256;
    const OPT_OUTPUT_ALL: i32 = 257;

    let specs = [
        OptSpec { long: "algorithm", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
        OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "find", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: OPT_OUTPUT_ALL },
        OptSpec { long: "algorithm-params", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "reset", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "raw", short: None, arg_kind: OptArgKind::None, val: OPT_RAW },
        OptSpec { long: "size", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "streams", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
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

    let mut act = ZramAct::None;
    let mut find = false;
    let mut inbytes = false;
    let mut no_headings = false;
    let mut algorithm: Option<Vec<u8>> = None;
    let mut algorithm_params: Option<Vec<u8>> = None;
    let mut size: u64 = 0;
    let mut nstreams: u64 = 0;
    let mut cols: Vec<Vec<u8>> = Vec::new();
    let mut saw_o = false;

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
                    algorithm = arg.map(|a| a.to_vec());
                } else if v == b'b' as i32 {
                    inbytes = true;
                } else if v == b'f' as i32 {
                    if saw_o {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"output", b"find"));
                        return 1;
                    }
                    if act == ZramAct::Reset {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"reset", b"find"));
                        return 1;
                    }
                    find = true;
                } else if v == b'o' as i32 {
                    if find {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"find", b"output"));
                        return 1;
                    }
                    if act == ZramAct::Reset {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"reset", b"output"));
                        return 1;
                    }
                    if act == ZramAct::Create {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"size", b"output"));
                        return 1;
                    }
                    saw_o = true;
                    for p in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        if !p.is_empty() {
                            cols.push(p.to_vec());
                        }
                    }
                } else if v == OPT_OUTPUT_ALL {
                    cols = [
                        b"NAME".as_slice(), b"DISKSIZE", b"DATA", b"COMPR", b"ALGORITHM",
                        b"STREAMS", b"ZERO-PAGES", b"TOTAL", b"MEM-LIMIT", b"MEM-USED",
                        b"MIGRATED", b"COMP-RATIO", b"MOUNTPOINT",
                    ]
                    .iter()
                    .map(|c| c.to_vec())
                    .collect();
                } else if v == b'p' as i32 {
                    algorithm_params = arg.map(|a| a.to_vec());
                } else if v == b'n' as i32 {
                    no_headings = true;
                } else if v == b'r' as i32 {
                    if find {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"find", b"reset"));
                        return 1;
                    }
                    if saw_o {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"output", b"reset"));
                        return 1;
                    }
                    if act == ZramAct::Create {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"size", b"reset"));
                        return 1;
                    }
                    act = ZramAct::Reset;
                } else if v == b's' as i32 {
                    if saw_o {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"output", b"size"));
                        return 1;
                    }
                    if act == ZramAct::Reset {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"reset", b"size"));
                        return 1;
                    }
                    match parse_ul_size_or_err(program_name, arg.as_deref().unwrap_or(b""), b"failed to parse size") {
                        Ok(s) => size = s,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                    act = ZramAct::Create;
                } else if v == b't' as i32 {
                    match parse_ul_u64_or_err(program_name, arg.as_deref().unwrap_or(b""), b"failed to parse streams") {
                        Ok(n) => nstreams = n,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                }
            }
        }
    }

    if find && !parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"option --find is mutually exclusive with <device>"));
        return 1;
    }
    if act == ZramAct::None {
        act = if find { ZramAct::FindOnly } else { ZramAct::Status };
    }
    if act != ZramAct::Reset && parsed.operands.len() > 1 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"only one <device> at a time is allowed"));
        return 1;
    }
    if (act == ZramAct::Status || act == ZramAct::FindOnly)
        && (algorithm.is_some() || algorithm_params.is_some() || nstreams > 0)
    {
        emit_stderr(
            sys,
            &format_ul_warnx(
                program_name,
                b"options --algorithm, --algorithm-params, and --streams must be combined with --size",
            ),
        );
        return 1;
    }

    match act {
        ZramAct::Status => {
            if cols.is_empty() {
                cols = [b"NAME".as_slice(), b"ALGORITHM", b"DISKSIZE", b"DATA", b"COMPR", b"TOTAL", b"STREAMS", b"MOUNTPOINT"]
                    .iter()
                    .map(|c| c.to_vec())
                    .collect();
            }
            let mut devs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            if let Some(op) = parsed.operands.first() {
                let sdir = zram_sysfs_dir(op);
                let exists = sdir.as_ref().is_some_and(|d| sys.stat(d, true).is_ok())
                    && sys.stat(op, true).is_ok();
                if !exists {
                    emit_stderr(sys, &format_ul_warn(program_name, op, 19)); // ENODEV
                    return 1;
                }
                devs.push((op.to_vec(), sdir.unwrap()));
            } else if let Ok(entries) = sys.read_dir(b"/dev") {
                let mut names: Vec<Vec<u8>> = entries
                    .into_iter()
                    .map(|(n, _)| n)
                    .filter(|n| n.starts_with(b"zram") && n[4..].iter().all(|b| b.is_ascii_digit()))
                    .collect();
                names.sort();
                for n in names {
                    let mut d = b"/dev/".to_vec();
                    d.extend_from_slice(&n);
                    let mut sdir = b"/sys/block/".to_vec();
                    sdir.extend_from_slice(&n);
                    if read_sys_u64(sys, &sdir, b"disksize").unwrap_or(0) > 0 {
                        devs.push((d, sdir));
                    }
                }
            }
            if devs.is_empty() {
                return 0;
            }
            let mut out = Vec::new();
            if !no_headings {
                for (i, c) in cols.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(c);
                }
                out.push(b'\n');
            }
            for (dname, sdir) in devs {
                let dsz = read_sys_u64(sys, &sdir, b"disksize").unwrap_or(0);
                let alg = read_sys_str(sys, &sdir, b"comp_algorithm");
                for (i, c) in cols.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    let val = match c.as_slice() {
                        b"NAME" => dname.clone(),
                        b"DISKSIZE" => {
                            if inbytes {
                                format!("{dsz}").into_bytes()
                            } else {
                                ul_size_to_human(dsz, false, false, false)
                            }
                        }
                        b"ALGORITHM" => alg.clone(),
                        b"STREAMS" => format!("{}", read_sys_u64(sys, &sdir, b"max_comp_streams").unwrap_or(0)).into_bytes(),
                        _ => b"-".to_vec(),
                    };
                    out.extend_from_slice(&val);
                }
                out.push(b'\n');
            }
            return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
        }
        ZramAct::Reset => {
            if parsed.operands.is_empty() {
                emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
                return 1;
            }
            let mut rc = 0;
            for op in &parsed.operands {
                let sdir = zram_sysfs_dir(op);
                let exists = sdir.as_ref().is_some_and(|d| sys.stat(d, true).is_ok())
                    && sys.stat(op, true).is_ok();
                if !exists {
                    let mut msg = op.to_vec();
                    msg.extend_from_slice(b": failed to reset");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, 19));
                    rc = 1;
                    continue;
                }
                if let Err(e) = write_sys_str(sys, sdir.as_ref().unwrap(), b"reset", b"1\n") {
                    let mut msg = op.to_vec();
                    msg.extend_from_slice(b": failed to reset");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    rc = 1;
                }
            }
            return rc;
        }
        ZramAct::FindOnly | ZramAct::Create => {
            let (devname, sdir) = if find {
                let mut picked = None;
                for i in 0..256u32 {
                    let sd = format!("/sys/block/zram{i}");
                    if sys.stat(sd.as_bytes(), true).is_ok()
                        && read_sys_u64(sys, sd.as_bytes(), b"disksize").unwrap_or(0) == 0
                    {
                        picked = Some((format!("/dev/zram{i}").into_bytes(), sd.into_bytes()));
                        break;
                    }
                }
                let Some(p) = picked else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"no free zram device found"));
                    return 1;
                };
                p
            } else {
                let Some(op) = parsed.operands.first() else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
                    return 1;
                };
                let Some(sd) = zram_sysfs_dir(op) else {
                    emit_stderr(sys, &format_ul_warn(program_name, op, 19));
                    return 1;
                };
                if sys.stat(&sd, true).is_err() || sys.stat(op, true).is_err() {
                    emit_stderr(sys, &format_ul_warn(program_name, op, 19));
                    return 1;
                }
                (op.to_vec(), sd)
            };

            if act == ZramAct::FindOnly {
                let mut out = devname;
                out.push(b'\n');
                return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
            }

            if let Err(e) = write_sys_str(sys, &sdir, b"reset", b"1\n") {
                let mut msg = devname;
                msg.extend_from_slice(b": failed to reset");
                emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                return 1;
            }
            if nstreams > 0 {
                if let Err(e) = write_sys_str(
                    sys,
                    &sdir,
                    b"max_comp_streams",
                    format!("{nstreams}\n").as_bytes(),
                ) {
                    let mut msg = devname;
                    msg.extend_from_slice(b": failed to set number of streams");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    return 1;
                }
            }
            if let Some(ref alg) = algorithm {
                if let Err(e) = write_sys_str(sys, &sdir, b"comp_algorithm", alg) {
                    let mut msg = devname;
                    msg.extend_from_slice(b": failed to set algorithm");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    return 1;
                }
            }
            if let Some(ref params) = algorithm_params {
                if let Err(e) = write_sys_str(sys, &sdir, b"algorithm_params", params) {
                    let mut msg = devname;
                    msg.extend_from_slice(b": failed to set algorithm parameters");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    return 1;
                }
            }
            let sz_s = format!("{size}\n").into_bytes();
            if let Err(e) = write_sys_str(sys, &sdir, b"disksize", &sz_s) {
                let msg = format!("{}: failed to set disksize ({size} bytes)", core::str::from_utf8(&devname).unwrap_or(""));
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), e));
                return 1;
            }
            if find {
                let mut out = devname;
                out.push(b'\n');
                return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
            }
            return 0;
        }
        ZramAct::None => 0,
    }
}
