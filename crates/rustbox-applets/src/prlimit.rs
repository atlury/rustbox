// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_pid_or_err,
    parse_ul_size_or_err, scols_column_width,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const RLIM64_INFINITY: u64 = u64::MAX;

#[derive(Clone, Copy)]
struct ResDesc {
    id: i32,
    name: &'static str,
    desc: &'static str,
    units: &'static str,
    parse_unit: u64,
}

// Ordered by RLIMIT enum 0..15 / util-linux sys-utils/prlimit.c `res_descs`
// Displayed in AS..STACK alphabetical enum order matching `prlimit_refs` in util-linux!
const RESOURCES: [ResDesc; 16] = [
    ResDesc { id: 9,  name: "AS",         desc: "address space limit",                units: "bytes",     parse_unit: 1 },
    ResDesc { id: 4,  name: "CORE",       desc: "max core file size",                 units: "bytes",     parse_unit: 1 },
    ResDesc { id: 0,  name: "CPU",        desc: "CPU time",                           units: "seconds",   parse_unit: 1 },
    ResDesc { id: 2,  name: "DATA",       desc: "max data size",                      units: "bytes",     parse_unit: 1 },
    ResDesc { id: 1,  name: "FSIZE",      desc: "max file size",                      units: "bytes",     parse_unit: 1 },
    ResDesc { id: 10, name: "LOCKS",      desc: "max number of file locks held",      units: "locks",     parse_unit: 1 },
    ResDesc { id: 8,  name: "MEMLOCK",    desc: "max locked-in-memory address space", units: "bytes",     parse_unit: 1 },
    ResDesc { id: 12, name: "MSGQUEUE",   desc: "max bytes in POSIX mqueues",         units: "bytes",     parse_unit: 1 },
    ResDesc { id: 13, name: "NICE",       desc: "max nice prio allowed to raise",     units: "",          parse_unit: 1 },
    ResDesc { id: 7,  name: "NOFILE",     desc: "max number of open files",           units: "files",     parse_unit: 1 },
    ResDesc { id: 6,  name: "NPROC",      desc: "max number of processes",            units: "processes", parse_unit: 1 },
    ResDesc { id: 5,  name: "RSS",        desc: "max resident set size",              units: "bytes",     parse_unit: 1 },
    ResDesc { id: 14, name: "RTPRIO",     desc: "max real-time priority",             units: "",          parse_unit: 1 },
    ResDesc { id: 15, name: "RTTIME",     desc: "timeout for real-time tasks",        units: "microsecs", parse_unit: 1 },
    ResDesc { id: 11, name: "SIGPENDING", desc: "max number of pending signals",      units: "signals",   parse_unit: 1 },
    ResDesc { id: 3,  name: "STACK",      desc: "max stack size",                     units: "bytes",     parse_unit: 1 },
];

#[derive(Clone, Copy)]
enum Col {
    Resource,
    Description,
    Soft,
    Hard,
    Units,
}

impl Col {
    fn header(self) -> &'static str {
        match self {
            Self::Resource => "RESOURCE",
            Self::Description => "DESCRIPTION",
            Self::Soft => "SOFT",
            Self::Hard => "HARD",
            Self::Units => "UNITS",
        }
    }

    fn from_name(name: &[u8]) -> Option<Self> {
        if name.eq_ignore_ascii_case(b"RESOURCE") {
            Some(Self::Resource)
        } else if name.eq_ignore_ascii_case(b"DESCRIPTION") {
            Some(Self::Description)
        } else if name.eq_ignore_ascii_case(b"SOFT") {
            Some(Self::Soft)
        } else if name.eq_ignore_ascii_case(b"HARD") {
            Some(Self::Hard)
        } else if name.eq_ignore_ascii_case(b"UNITS") {
            Some(Self::Units)
        } else {
            None
        }
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [--<resource>=<limit>] [-p PID]\n {p} [options] [--<resource>=<limit>] COMMAND\n\nShow or change the resource limits of a process.\n\nOptions:\n -p, --pid <pid>        process id\n -o, --output <list>    define which output columns to use\n     --noheadings       don't print headings\n     --raw              use the raw output format\n     --verbose          verbose output\n -h, --help             display this help\n -V, --version          display version\n\nResources:\n -c, --core             maximum size of core files created\n -d, --data             maximum size of a process's data segment\n -e, --nice             maximum nice priority allowed to raise\n -f, --fsize            maximum size of files written by the process\n -i, --sigpending       maximum number of pending signals\n -l, --memlock          maximum size a process may lock into memory\n -m, --rss              maximum resident set size\n -n, --nofile           maximum number of open files\n -q, --msgqueue         maximum bytes in POSIX message queues\n -r, --rtprio           maximum real-time scheduling priority\n -s, --stack            maximum stack size\n -t, --cpu              maximum amount of CPU time in seconds\n -u, --nproc            maximum number of user processes\n -v, --as               size of virtual memory\n -x, --locks            maximum number of file locks\n -y, --rttime           CPU time in microseconds a process scheduled\n                        under real-time scheduling\n\nArguments:\n <limit> is defined as a range soft:hard, soft:, :hard or a value to\n         define both limits (e.g. -e=0:10 -r=:10).\n\nAvailable output columns:\n DESCRIPTION  resource description\n    RESOURCE  resource name\n        SOFT  soft limit\n        HARD  hard limit (ceiling)\n       UNITS  units\n\nFor more details see prlimit(1).\n"
    )
    .into_bytes()
}

fn parse_limit_val(prog: &[u8], s: &[u8], is_bytes: bool) -> Result<u64, Vec<u8>> {
    if s == b"unlimited" {
        return Ok(RLIM64_INFINITY);
    }
    if is_bytes {
        parse_ul_size_or_err(prog, s, b"failed to parse resource limit")
    } else {
        core::str::from_utf8(s)
            .ok()
            .and_then(|t| t.parse::<u64>().ok())
            .ok_or_else(|| format_ul_warnx(prog, b"failed to parse resource limit"))
    }
}

fn parse_limit_pair(
    prog: &[u8],
    spec: &[u8],
    cur_soft: u64,
    cur_hard: u64,
    is_bytes: bool,
) -> Result<(u64, u64), Vec<u8>> {
    if let Some(colon) = spec.iter().position(|&b| b == b':') {
        let soft_s = &spec[..colon];
        let hard_s = &spec[colon + 1..];
        let soft = if soft_s.is_empty() {
            cur_soft
        } else {
            parse_limit_val(prog, soft_s, is_bytes)?
        };
        let hard = if hard_s.is_empty() {
            cur_hard
        } else {
            parse_limit_val(prog, hard_s, is_bytes)?
        };
        Ok((soft, hard))
    } else {
        let v = parse_limit_val(prog, spec, is_bytes)?;
        Ok((v, v))
    }
}

fn format_rlim(val: u64) -> String {
    if val == RLIM64_INFINITY {
        String::from("unlimited")
    } else {
        format!("{val}")
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    const OPT_NOHEADINGS: i32 = 256;
    const OPT_RAW: i32 = 257;
    const OPT_VERBOSE: i32 = 258;
    let specs = [
        OptSpec { long: "pid", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "noheadings", short: None, arg_kind: OptArgKind::None, val: OPT_NOHEADINGS },
        OptSpec { long: "raw", short: None, arg_kind: OptArgKind::None, val: OPT_RAW },
        OptSpec { long: "verbose", short: None, arg_kind: OptArgKind::None, val: OPT_VERBOSE },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "as", short: Some(b'v'), arg_kind: OptArgKind::Optional, val: b'v' as i32 },
        OptSpec { long: "core", short: Some(b'c'), arg_kind: OptArgKind::Optional, val: b'c' as i32 },
        OptSpec { long: "cpu", short: Some(b't'), arg_kind: OptArgKind::Optional, val: b't' as i32 },
        OptSpec { long: "data", short: Some(b'd'), arg_kind: OptArgKind::Optional, val: b'd' as i32 },
        OptSpec { long: "fsize", short: Some(b'f'), arg_kind: OptArgKind::Optional, val: b'f' as i32 },
        OptSpec { long: "locks", short: Some(b'x'), arg_kind: OptArgKind::Optional, val: b'x' as i32 },
        OptSpec { long: "memlock", short: Some(b'l'), arg_kind: OptArgKind::Optional, val: b'l' as i32 },
        OptSpec { long: "msgqueue", short: Some(b'q'), arg_kind: OptArgKind::Optional, val: b'q' as i32 },
        OptSpec { long: "nice", short: Some(b'e'), arg_kind: OptArgKind::Optional, val: b'e' as i32 },
        OptSpec { long: "nofile", short: Some(b'n'), arg_kind: OptArgKind::Optional, val: b'n' as i32 },
        OptSpec { long: "nproc", short: Some(b'u'), arg_kind: OptArgKind::Optional, val: b'u' as i32 },
        OptSpec { long: "rss", short: Some(b'm'), arg_kind: OptArgKind::Optional, val: b'm' as i32 },
        OptSpec { long: "rtprio", short: Some(b'r'), arg_kind: OptArgKind::Optional, val: b'r' as i32 },
        OptSpec { long: "rttime", short: Some(b'y'), arg_kind: OptArgKind::Optional, val: b'y' as i32 },
        OptSpec { long: "sigpending", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
        OptSpec { long: "stack", short: Some(b's'), arg_kind: OptArgKind::Optional, val: b's' as i32 },
    ];

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut pid: Option<i32> = None;
    let mut columns = vec![
        Col::Resource,
        Col::Description,
        Col::Soft,
        Col::Hard,
        Col::Units,
    ];
    let mut no_headings = false;
    let mut raw = false;
    let mut show_ops: Vec<(usize, Option<&[u8]>)> = Vec::new();
    let positionals = parsed.operands;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, &format_help(prog)),
            OptEvent::Version => return emit_out(sys, prog, &format_ul_version(prog)),
            OptEvent::Option { val, arg } => match val {
                x if x == b'p' as i32 => {
                    if let Some(v) = arg {
                        match parse_ul_pid_or_err(prog, v, b"failed to parse pid") {
                            Ok(p) => pid = Some(p),
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                x if x == b'o' as i32 => {
                    if let Some(v) = arg {
                        let mut cols = Vec::new();
                        for part in v.split(|&b| b == b',') {
                            let Some(c) = Col::from_name(part) else {
                                let mut m = b"unknown column: ".to_vec();
                                m.extend_from_slice(part);
                                emit_stderr(sys, &format_ul_warnx(prog, &m));
                                return 1;
                            };
                            cols.push(c);
                        }
                        columns = cols;
                    }
                }
                OPT_NOHEADINGS => no_headings = true,
                OPT_RAW => raw = true,
                OPT_VERBOSE => {}
                x if x == b'h' as i32 => return emit_out(sys, prog, &format_help(prog)),
                x if x == b'V' as i32 => return emit_out(sys, prog, &format_ul_version(prog)),
                x if x == b'v' as i32 => show_ops.push((0, arg)),
                x if x == b'c' as i32 => show_ops.push((1, arg)),
                x if x == b't' as i32 => show_ops.push((2, arg)),
                x if x == b'd' as i32 => show_ops.push((3, arg)),
                x if x == b'f' as i32 => show_ops.push((4, arg)),
                x if x == b'x' as i32 => show_ops.push((5, arg)),
                x if x == b'l' as i32 => show_ops.push((6, arg)),
                x if x == b'q' as i32 => show_ops.push((7, arg)),
                x if x == b'e' as i32 => show_ops.push((8, arg)),
                x if x == b'n' as i32 => show_ops.push((9, arg)),
                x if x == b'u' as i32 => show_ops.push((10, arg)),
                x if x == b'm' as i32 => show_ops.push((11, arg)),
                x if x == b'r' as i32 => show_ops.push((12, arg)),
                x if x == b'y' as i32 => show_ops.push((13, arg)),
                x if x == b'i' as i32 => show_ops.push((14, arg)),
                x if x == b's' as i32 => show_ops.push((15, arg)),
                _ => {}
            },
        }
    }

    if pid.is_some() && !positionals.is_empty() {
        emit_stderr(
            sys,
            &format_ul_warnx(prog, b"options --pid and COMMAND are mutually exclusive"),
        );
        return 1;
    }

    let target_pid = pid.unwrap_or(0);
    if show_ops.is_empty() {
        for idx in 0..RESOURCES.len() {
            show_ops.push((idx, None));
        }
    }

    let mut any_modify = false;
    let mut rows: Vec<[String; 5]> = Vec::new();
    for &(idx, spec) in &show_ops {
        let res = &RESOURCES[idx];
        let is_bytes = res.units == "bytes" && res.parse_unit == 1;
        let cur = match sys.prlimit64_call(target_pid, res.id, None) {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("failed to get the {} resource limit", res.name);
                emit_stderr(sys, &format_ul_warn(prog, msg.as_bytes(), e));
                return 1;
            }
        };
        let final_lim = if let Some(sp) = spec {
            any_modify = true;
            let (soft, hard) = match parse_limit_pair(prog, sp, cur.0, cur.1, is_bytes) {
                Ok(p) => p,
                Err(e) => {
                    emit_stderr(sys, &e);
                    return 1;
                }
            };
            if let Err(e) = sys.prlimit64_call(target_pid, res.id, Some((soft, hard))) {
                let msg = format!("failed to set the {} resource limit", res.name);
                emit_stderr(sys, &format_ul_warn(prog, msg.as_bytes(), e));
                return 1;
            }
            (soft, hard)
        } else {
            cur
        };

        rows.push([
            String::from(res.name),
            String::from(res.desc),
            format_rlim(final_lim.0),
            format_rlim(final_lim.1),
            String::from(res.units),
        ]);
    }

    if !positionals.is_empty() {
        let err = sys.execvp(positionals[0], &positionals);
        let (code, msg) = format_ul_errexec(prog, positionals[0], err);
        emit_stderr(sys, &msg);
        return code;
    }

    if any_modify && show_ops.iter().all(|(_, s)| s.is_some()) {
        return 0;
    }

    let col_idx = |c: Col| -> usize {
        match c {
            Col::Resource => 0,
            Col::Description => 1,
            Col::Soft => 2,
            Col::Hard => 3,
            Col::Units => 4,
        }
    };

    let mut out = Vec::new();
    if raw {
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
                out.extend_from_slice(r[col_idx(*c)].as_bytes());
            }
            out.push(b'\n');
        }
    } else {
        let mut widths = vec![0usize; columns.len()];
        for (i, c) in columns.iter().enumerate() {
            let mut wmax = 0usize;
            for r in &rows {
                wmax = wmax.max(r[col_idx(*c)].len());
            }
            widths[i] = scols_column_width(wmax, c.header().len(), 0, no_headings);
        }
        if !no_headings {
            let mut line = String::new();
            for (i, c) in columns.iter().enumerate() {
                if i > 0 {
                    line.push(' ');
                }
                let is_last = i + 1 == columns.len();
                let right_align = matches!(c, Col::Soft | Col::Hard);
                if right_align {
                    line.push_str(&format!("{:>width$}", c.header(), width = widths[i]));
                } else if is_last {
                    line.push_str(c.header());
                } else {
                    line.push_str(&format!("{:<width$}", c.header(), width = widths[i]));
                }
            }
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        for r in &rows {
            let mut line = String::new();
            for (i, c) in columns.iter().enumerate() {
                let val = &r[col_idx(*c)];
                if i > 0 {
                    line.push(' ');
                }
                let is_last = i + 1 == columns.len();
                let right_align = matches!(c, Col::Soft | Col::Hard);
                if right_align {
                    line.push_str(&format!("{:>width$}", val, width = widths[i]));
                } else if is_last {
                    line.push_str(val);
                } else {
                    line.push_str(&format!("{:<width$}", val, width = widths[i]));
                }
            }
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
    }

    emit_out(sys, prog, &out)
}
