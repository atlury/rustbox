// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    days_from_civil, format_ul_version, parse_ul_u64_or_err, utc_parts_from_unix,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 25] = [
    OptSpec { long: "show", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "get", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "set", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "hctosys", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "systohc", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "systz", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "adjust", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "param-get", short: None, arg_kind: OptArgKind::Required, val: 259 },
    OptSpec { long: "param-set", short: None, arg_kind: OptArgKind::Required, val: 260 },
    OptSpec { long: "param-index", short: None, arg_kind: OptArgKind::Required, val: 261 },
    OptSpec { long: "vl-read", short: None, arg_kind: OptArgKind::None, val: 262 },
    OptSpec { long: "vl-clear", short: None, arg_kind: OptArgKind::None, val: 263 },
    OptSpec { long: "predict", short: None, arg_kind: OptArgKind::None, val: 264 },
    OptSpec { long: "utc", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "localtime", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "rtc", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "directisa", short: None, arg_kind: OptArgKind::None, val: 265 },
    OptSpec { long: "date", short: None, arg_kind: OptArgKind::Required, val: 266 },
    OptSpec { long: "delay", short: None, arg_kind: OptArgKind::Required, val: 267 },
    OptSpec { long: "update-drift", short: None, arg_kind: OptArgKind::None, val: 268 },
    OptSpec { long: "noadjfile", short: None, arg_kind: OptArgKind::None, val: 269 },
    OptSpec { long: "adjfile", short: None, arg_kind: OptArgKind::Required, val: 270 },
    OptSpec { long: "test", short: None, arg_kind: OptArgKind::None, val: 271 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

const EXTRA_SPEC: [OptSpec<'static>; 1] = [OptSpec {
    long: "",
    short: Some(b'V'),
    arg_kind: OptArgKind::None,
    val: b'V' as i32,
}];

#[derive(Clone, Copy, PartialEq, Eq)]
enum HwFunc {
    Show,
    Get,
    Set,
    HcToSys,
    SysToHc,
    Systz,
    Adjust,
    ParamGet,
    ParamSet,
    VlRead,
    VlClear,
    Predict,
}

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [function] [option...]\n\nTime clocks utility.\n\nFunctions:\n -r, --show                      display the RTC time\n     --get                       display drift corrected RTC time\n     --set                       set the RTC according to --date\n -s, --hctosys                   set the system time from the RTC\n -w, --systohc                   set the RTC from the system time\n     --systz                     send timescale configurations to the kernel\n -a, --adjust                    adjust the RTC to account for systematic drift\n     --param-get <param>         display the RTC parameter\n     --param-set <param>=<value> set the RTC parameter\n     --param-index <number>      parameter index (default 0)\n     --vl-read                   read voltage low information\n     --vl-clear                  clear voltage low information\n     --predict                   predict the drifted RTC time according to --date\n\nOptions:\n -u, --utc                       the RTC timescale is UTC\n -l, --localtime                 the RTC timescale is Local\n -f, --rtc <file>                use an alternate file to /dev/rtc\n     --directisa                 use the ISA bus instead of /dev/rtc access\n     --date <time>               date/time input for --set and --predict\n     --delay <sec>               delay used when set new RTC time\n     --update-drift              update the RTC drift factor\n     --noadjfile                 do not use /etc/adjtime\n     --adjfile <file>            use an alternate file to /etc/adjtime\n     --test                      dry run; implies --verbose\n -v, --verbose                   display more details\n\n -h, --help                      display this help\n -V, --version                   display version\n\nArguments:\n <param> is either a numeric RTC parameter value or one of these aliases:\n   - features: supported features (0x0)\n   - correction: time correction (0x1)\n   - bsm: backup switch mode (0x2)\n   See Kernel's include/uapi/linux/rtc.h for parameters and values.\n\n <param> and <value> accept hexadecimal values if prefixed with 0x, otherwise decimal.\n\nFor more details see hwclock(8).\n"
    )
    .into_bytes()
}

fn parse_date_iso(arg: &[u8]) -> Option<(i64, u32)> {
    let s = core::str::from_utf8(arg.trim_ascii()).ok()?;
    if let Some(rest) = s.strip_prefix('@') {
        let sec = rest.trim().parse::<i64>().ok()?;
        return Some((sec, 0));
    }
    let norm = s.replace('T', " ");
    let mut parts = norm.split_whitespace();
    let d_str = parts.next()?;
    let t_str = parts.next().unwrap_or("00:00:00");
    let d_nums: Vec<&str> = d_str.split('-').collect();
    if d_nums.len() != 3 {
        return None;
    }
    let year: i64 = d_nums[0].parse().ok()?;
    let mon: u32 = d_nums[1].parse().ok()?;
    let day: u32 = d_nums[2].parse().ok()?;
    let (hms, frac) = match t_str.split_once('.') {
        Some((a, b)) => (a, b),
        None => (t_str, ""),
    };
    let hms_clean = hms.split(['+', '-', 'Z']).next().unwrap_or(hms);
    let t_nums: Vec<&str> = hms_clean.split(':').collect();
    if t_nums.len() != 3 {
        return None;
    }
    let hour: i64 = t_nums[0].parse().ok()?;
    let min: i64 = t_nums[1].parse().ok()?;
    let sec: i64 = t_nums[2].parse().ok()?;
    let mut usec = 0u32;
    let mut mul = 100_000u32;
    for &b in frac.as_bytes() {
        if !b.is_ascii_digit() {
            break;
        }
        if mul > 0 {
            usec += u32::from(b - b'0') * mul;
            mul /= 10;
        }
    }
    let epoch = days_from_civil(year, mon, day) * 86400 + hour * 3600 + min * 60 + sec;
    Some((epoch, usec))
}

fn format_hwclock_iso(sec: i64, usec: u32) -> Vec<u8> {
    let (year, mon, day, hour, min, s, _) = utc_parts_from_unix(sec);
    format!("{year:04}-{mon:02}-{day:02} {hour:02}:{min:02}:{s:02}.{usec:06}+00:00\n").into_bytes()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut all_specs = Vec::with_capacity(SPECS.len() + EXTRA_SPEC.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&EXTRA_SPEC);

    let parsed = match parse_getopt_long(
        prog,
        args,
        &all_specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut func: Option<HwFunc> = None;
    let mut verbose = false;
    let mut _testing = false;
    let mut rtc_override: Option<Vec<u8>> = None;
    let mut date_opt: Option<Vec<u8>> = None;
    let mut _adjfile: Vec<u8> = b"/etc/adjtime".to_vec();
    let mut _noadjfile = false;
    let mut _utc_flag = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                114 => func = Some(HwFunc::Show),     // -r
                256 => func = Some(HwFunc::Get),      // --get
                257 => func = Some(HwFunc::Set),      // --set
                115 => func = Some(HwFunc::HcToSys),  // -s
                119 => func = Some(HwFunc::SysToHc),  // -w
                258 => func = Some(HwFunc::Systz),    // --systz
                97 => func = Some(HwFunc::Adjust),    // -a
                259 => func = Some(HwFunc::ParamGet), // --param-get
                260 => func = Some(HwFunc::ParamSet), // --param-set
                262 => func = Some(HwFunc::VlRead),   // --vl-read
                263 => func = Some(HwFunc::VlClear),  // --vl-clear
                264 => func = Some(HwFunc::Predict),  // --predict
                117 => _utc_flag = true,              // -u
                108 => _utc_flag = false,             // -l
                102 => rtc_override = arg.map(|a| a.to_vec()),
                261 => {
                    if let Err(err) = parse_ul_u64_or_err(prog, arg.unwrap_or(b""), b"invalid parameter index") {
                        let _ = emit_stderr(sys, &err);
                        return 1;
                    }
                }
                266 => date_opt = arg.map(|a| a.to_vec()),
                269 => _noadjfile = true,
                270 => {
                    if let Some(a) = arg {
                        _adjfile = a.to_vec();
                    }
                }
                271 => {
                    _testing = true;
                    verbose = true;
                }
                118 => verbose = true, // -v
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    let mode = func.unwrap_or(HwFunc::Show);
    if mode == HwFunc::Set {
        let Some(ref d) = date_opt else {
            let msg = format!(
                "{}: --date is required for --set option\n",
                String::from_utf8_lossy(prog)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        if parse_date_iso(d).is_none() {
            let msg = format!(
                "{}: invalid date '{}'\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(d)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
    }
    if !matches!(mode, HwFunc::Show | HwFunc::Get | HwFunc::Predict) {
        // N39: Reject unsupported mutating/control modes explicitly instead of silently returning 0.
        let mode_name = match mode {
            HwFunc::Set => "--set",
            HwFunc::HcToSys => "--hctosys",
            HwFunc::SysToHc => "--systohc",
            HwFunc::Systz => "--systz",
            HwFunc::Adjust => "--adjust",
            HwFunc::ParamGet => "--param-get",
            HwFunc::ParamSet => "--param-set",
            HwFunc::VlRead => "--vl-read",
            HwFunc::VlClear => "--vl-clear",
            HwFunc::Show | HwFunc::Get | HwFunc::Predict => "",
        };
        let msg = format!(
            "{}: {mode_name} operation is not supported in this build (ENOTSUP)\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }
    if mode == HwFunc::Predict {
        let Some(ref d) = date_opt else {
            let msg = format!(
                "{}: --date is required for --predict option\n",
                String::from_utf8_lossy(prog)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        let Some((sec, usec)) = parse_date_iso(d) else {
            let msg = format!(
                "{}: invalid date '{}'\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(d)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        let ts = format_hwclock_iso(sec, usec);
        return emit_out(sys, prog, &ts);
    }

    if verbose {
        let v = format_ul_version(prog);
        if emit_out(sys, prog, &v) != 0 {
            return 1;
        }
        if let Ok((sec, nsec)) = sys.clock_realtime_timespec() {
            let usec = (nsec.max(0) / 1000) as u32;
            let st_line = format!("System Time: {sec}.{usec:06}\n");
            if emit_out(sys, prog, st_line.as_bytes()) != 0 {
                return 1;
            }
        }
    }

    let candidates: Vec<&[u8]> = if let Some(ref p) = rtc_override {
        alloc::vec![p.as_slice()]
    } else {
        alloc::vec![b"/dev/rtc", b"/dev/rtc0", b"/dev/misc/rtc"]
    };

    for path in candidates {
        if verbose {
            let msg = format!("Trying to open: {}\n", String::from_utf8_lossy(path));
            if emit_out(sys, prog, msg.as_bytes()) != 0 {
                return 1;
            }
        }
        if let Ok(fd) = sys.open_file_read(path) {
            let tm_res = sys.rtc_read_time(fd);
            let _ = sys.close_fd(fd);
            if let Ok(tm) = tm_res {
                if matches!(mode, HwFunc::Show | HwFunc::Get) {
                    let sec = days_from_civil(
                        (tm.year + 1900) as i64,
                        (tm.mon + 1) as u32,
                        tm.mday as u32,
                    ) * 86400
                        + (tm.hour as i64) * 3600
                        + (tm.min as i64) * 60
                        + (tm.sec as i64);
                    let out = format_hwclock_iso(sec, 0);
                    return emit_out(sys, prog, &out);
                }
                return 0;
            }
        }
    }

    if verbose {
        let _ = emit_out(sys, prog, b"No usable clock interface found.\n");
    }
    let err_main = format!(
        "{}: Cannot access the Hardware Clock via any known method.\n",
        String::from_utf8_lossy(prog)
    );
    let _ = emit_stderr(sys, err_main.as_bytes());
    if !verbose {
        let err_hint = format!(
            "{}: Use the --verbose option to see the details of our search for an access method.\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, err_hint.as_bytes());
    }
    1
}
