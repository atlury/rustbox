// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    cpulist_parse, format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const CHCPU_EXIT_SOMEOK: i32 = 64;
const SYS_CPU_ROOT: &str = "/sys/devices/system/cpu";

#[derive(Clone, Copy, PartialEq, Eq)]
enum CpuCmd {
    Enable,
    Disable,
    Configure,
    Deconfigure,
    Rescan,
    DispatchHorizontal,
    DispatchVertical,
}

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec {
        long: "configure",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "deconfigure",
        short: Some(b'g'),
        arg_kind: OptArgKind::Required,
        val: b'g' as i32,
    },
    OptSpec {
        long: "disable",
        short: Some(b'd'),
        arg_kind: OptArgKind::Required,
        val: b'd' as i32,
    },
    OptSpec {
        long: "dispatch",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
    },
    OptSpec {
        long: "enable",
        short: Some(b'e'),
        arg_kind: OptArgKind::Required,
        val: b'e' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "rescan",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options]\n\nConfigure CPUs in a multi-processor system.\n\nOptions:\n -e, --enable <cpu-list>       enable cpus\n -d, --disable <cpu-list>      disable cpus\n -c, --configure <cpu-list>    configure cpus\n -g, --deconfigure <cpu-list>  deconfigure cpus\n -p, --dispatch <mode>         set dispatching mode\n -r, --rescan                  trigger rescan of cpus\n -h, --help                    display this help\n -V, --version                 display version\n\nFor more details see chcpu(8).\n",
    );
    out
}

fn bit_is_set(words: &[u64], cpu: usize) -> bool {
    let idx = cpu / 64;
    let bit = cpu % 64;
    words.get(idx).map(|w| (w >> bit) & 1 != 0).unwrap_or(false)
}

fn clear_bit(words: &mut [u64], cpu: usize) {
    let idx = cpu / 64;
    let bit = cpu % 64;
    if let Some(w) = words.get_mut(idx) {
        *w &= !(1u64 << bit);
    }
}

fn count_bits(words: &[u64]) -> usize {
    words.iter().map(|w| w.count_ones() as usize).sum()
}

fn read_sys_cpu_s32(sys: &dyn Sys, rel: &str) -> Option<i32> {
    let path = format!("{SYS_CPU_ROOT}/{rel}");
    let bytes = sys.read_file(path.as_bytes()).ok()?;
    core::str::from_utf8(&bytes).ok()?.trim().parse::<i32>().ok()
}

fn write_sys_cpu_str(sys: &mut dyn Sys, rel: &str, val: &[u8]) -> Result<(), i32> {
    let path = format!("{SYS_CPU_ROOT}/{rel}");
    let fd = sys.open_wr_only_existing(path.as_bytes())?;
    let res = sys.write_fd(fd, val);
    let _ = sys.close_fd(fd);
    res
}

fn sys_cpu_exists(sys: &dyn Sys, rel: &str) -> bool {
    let path = format!("{SYS_CPU_ROOT}/{rel}");
    sys.stat(path.as_bytes(), true).is_ok()
}

fn determine_max_cpus(sys: &dyn Sys) -> usize {
    let mut size = 256usize;
    while size <= 131_072 {
        let mut mask = alloc::vec![0u8; size];
        match sys.sched_getaffinity_bytes(0, &mut mask) {
            Ok(n) if n > 0 => return n * 8,
            Err(22) => size *= 2, // EINVAL -> grow buffer
            _ => break,
        }
    }
    2048
}

fn exclusive_name(ch: i32) -> &'static [u8] {
    match ch {
        x if x == b'c' as i32 => b"configure",
        x if x == b'd' as i32 => b"disable",
        x if x == b'e' as i32 => b"enable",
        x if x == b'g' as i32 => b"deconfigure",
        _ => b"dispatch",
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let maxcpus = determine_max_cpus(sys);
    let mut online_words = if sys_cpu_exists(sys, "online") {
        let online_path = format!("{SYS_CPU_ROOT}/online");
        if let Ok(bytes) = sys.read_file(online_path.as_bytes()) {
            let trimmed = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
            let (w, _) = cpulist_parse(trimmed, maxcpus, false);
            Some(w)
        } else {
            None
        }
    } else {
        None
    };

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

    let mut excl_seen: Option<i32> = None;
    let mut cmd: Option<CpuCmd> = None;
    let mut cpu_words: Option<Vec<u64>> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'r' as i32 => cmd = Some(CpuCmd::Rescan),
                x if x == b'c' as i32
                    || x == b'd' as i32
                    || x == b'e' as i32
                    || x == b'g' as i32
                    || x == b'p' as i32 =>
                {
                    if let Some(prev) = excl_seen {
                        if prev != x {
                            emit_stderr(
                                sys,
                                &format_ul_exclusive_err(
                                    program_name,
                                    exclusive_name(prev),
                                    exclusive_name(x),
                                ),
                            );
                            return 1;
                        }
                    } else {
                        excl_seen = Some(x);
                    }
                    let a = arg.unwrap_or_default();
                    if x == b'p' as i32 {
                        if a == b"horizontal" {
                            cmd = Some(CpuCmd::DispatchHorizontal);
                        } else if a == b"vertical" {
                            cmd = Some(CpuCmd::DispatchVertical);
                        } else {
                            let mut msg = b"unsupported argument: ".to_vec();
                            msg.extend_from_slice(a);
                            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                            return 1;
                        }
                    } else {
                        cmd = Some(match x {
                            k if k == b'c' as i32 => CpuCmd::Configure,
                            k if k == b'd' as i32 => CpuCmd::Disable,
                            k if k == b'e' as i32 => CpuCmd::Enable,
                            _ => CpuCmd::Deconfigure,
                        });
                        let (w, rc) = cpulist_parse(a, maxcpus, true);
                        if rc == 2 {
                            let mut msg = b"invalid CPU number in CPU list: ".to_vec();
                            msg.extend_from_slice(a);
                            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                            return 1;
                        } else if rc != 0 {
                            let mut msg = b"failed to parse CPU list: ".to_vec();
                            msg.extend_from_slice(a);
                            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                            return 1;
                        }
                        cpu_words = Some(w);
                    }
                }
                _ => return 1,
            },
        }
    }

    if args.is_empty() || !parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let Some(chosen) = cmd else {
        return 1;
    };

    let mut stdout_buf = Vec::new();
    let rc = match chosen {
        CpuCmd::Rescan => {
            if !sys_cpu_exists(sys, "rescan") {
                emit_stderr(
                    sys,
                    &format_ul_warnx(
                        program_name,
                        b"This system does not support rescanning of CPUs",
                    ),
                );
                return 1;
            }
            if let Err(errno) = write_sys_cpu_str(sys, "rescan", b"1") {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"Failed to trigger rescan of CPUs", errno),
                );
                return 1;
            }
            stdout_buf.extend_from_slice(b"Triggered rescan of CPUs\n");
            0
        }
        CpuCmd::DispatchHorizontal | CpuCmd::DispatchVertical => {
            if !sys_cpu_exists(sys, "dispatching") {
                emit_stderr(
                    sys,
                    &format_ul_warnx(
                        program_name,
                        b"This system does not support setting the dispatching mode of CPUs",
                    ),
                );
                return 1;
            }
            if chosen == CpuCmd::DispatchHorizontal {
                if let Err(errno) = write_sys_cpu_str(sys, "dispatching", b"0") {
                    emit_stderr(
                        sys,
                        &format_ul_warn(
                            program_name,
                            b"Failed to set horizontal dispatch mode",
                            errno,
                        ),
                    );
                    return 1;
                }
                stdout_buf.extend_from_slice(b"Successfully set horizontal dispatching mode\n");
            } else {
                if let Err(errno) = write_sys_cpu_str(sys, "dispatching", b"1") {
                    emit_stderr(
                        sys,
                        &format_ul_warn(
                            program_name,
                            b"Failed to set vertical dispatch mode",
                            errno,
                        ),
                    );
                    return 1;
                }
                stdout_buf.extend_from_slice(b"Successfully set vertical dispatching mode\n");
            }
            0
        }
        CpuCmd::Enable | CpuCmd::Disable => {
            let enable = chosen == CpuCmd::Enable;
            let words = cpu_words.as_deref().unwrap_or(&[]);
            let mut fails = 0usize;
            for cpu in 0..maxcpus {
                if !bit_is_set(words, cpu) {
                    continue;
                }
                let dir_rel = format!("cpu{cpu}");
                if !sys_cpu_exists(sys, &dir_rel) {
                    let msg = format!("CPU {cpu} does not exist");
                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                    fails += 1;
                    continue;
                }
                let on_rel = format!("cpu{cpu}/online");
                if !sys_cpu_exists(sys, &on_rel) {
                    let msg = format!("CPU {cpu} is not hot pluggable");
                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                    fails += 1;
                    continue;
                }
                let online = read_sys_cpu_s32(sys, &on_rel).unwrap_or(-1);
                if online == 1 && enable {
                    stdout_buf.extend_from_slice(format!("CPU {cpu} is already enabled\n").as_bytes());
                    continue;
                }
                if online == 0 && !enable {
                    stdout_buf.extend_from_slice(format!("CPU {cpu} is already disabled\n").as_bytes());
                    continue;
                }
                let cfg_rel = format!("cpu{cpu}/configure");
                let configured = if sys_cpu_exists(sys, &cfg_rel) {
                    read_sys_cpu_s32(sys, &cfg_rel).unwrap_or(-1)
                } else {
                    -1
                };
                if enable {
                    match write_sys_cpu_str(sys, &on_rel, b"1") {
                        Ok(()) => {
                            stdout_buf.extend_from_slice(format!("CPU {cpu} enabled\n").as_bytes());
                        }
                        Err(errno) => {
                            let msg = if configured == 0 {
                                format!("CPU {cpu} enable failed (CPU is deconfigured)")
                            } else {
                                format!("CPU {cpu} enable failed")
                            };
                            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                            fails += 1;
                        }
                    }
                } else {
                    if let Some(ref onw) = online_words {
                        if count_bits(onw) == 1 {
                            let msg = format!("CPU {cpu} disable failed (last enabled CPU)");
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            fails += 1;
                            continue;
                        }
                    }
                    match write_sys_cpu_str(sys, &on_rel, b"0") {
                        Ok(()) => {
                            stdout_buf.extend_from_slice(format!("CPU {cpu} disabled\n").as_bytes());
                            if let Some(ref mut onw) = online_words {
                                clear_bit(onw, cpu);
                            }
                        }
                        Err(errno) => {
                            let msg = format!("CPU {cpu} disable failed");
                            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                            fails += 1;
                        }
                    }
                }
            }
            if fails == 0 {
                0
            } else if fails == maxcpus {
                1
            } else {
                CHCPU_EXIT_SOMEOK
            }
        }
        CpuCmd::Configure | CpuCmd::Deconfigure => {
            let configure = chosen == CpuCmd::Configure;
            let words = cpu_words.as_deref().unwrap_or(&[]);
            let mut fails = 0usize;
            for cpu in 0..maxcpus {
                if !bit_is_set(words, cpu) {
                    continue;
                }
                let dir_rel = format!("cpu{cpu}");
                if !sys_cpu_exists(sys, &dir_rel) {
                    let msg = format!("CPU {cpu} does not exist");
                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                    fails += 1;
                    continue;
                }
                let cfg_rel = format!("cpu{cpu}/configure");
                if !sys_cpu_exists(sys, &cfg_rel) {
                    let msg = format!("CPU {cpu} is not configurable");
                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                    fails += 1;
                    continue;
                }
                let cur = read_sys_cpu_s32(sys, &cfg_rel).unwrap_or(-1);
                if cur == 1 && configure {
                    stdout_buf.extend_from_slice(format!("CPU {cpu} is already configured\n").as_bytes());
                    continue;
                }
                if cur == 0 && !configure {
                    stdout_buf.extend_from_slice(format!("CPU {cpu} is already deconfigured\n").as_bytes());
                    continue;
                }
                if cur == 1 && !configure {
                    if let Some(ref onw) = online_words {
                        if bit_is_set(onw, cpu) {
                            let msg = format!("CPU {cpu} deconfigure failed (CPU is enabled)");
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            fails += 1;
                            continue;
                        }
                    }
                }
                let val = if configure { b"1" } else { b"0" };
                match write_sys_cpu_str(sys, &cfg_rel, val) {
                    Ok(()) => {
                        let line = if configure {
                            format!("CPU {cpu} configured\n")
                        } else {
                            format!("CPU {cpu} deconfigured\n")
                        };
                        stdout_buf.extend_from_slice(line.as_bytes());
                    }
                    Err(errno) => {
                        let msg = if configure {
                            format!("CPU {cpu} configure failed")
                        } else {
                            format!("CPU {cpu} deconfigure failed")
                        };
                        emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                        fails += 1;
                    }
                }
            }
            if fails == 0 {
                0
            } else if fails == maxcpus {
                1
            } else {
                CHCPU_EXIT_SOMEOK
            }
        }
    };

    if !stdout_buf.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &stdout_buf, 1) {
            return c;
        }
    }
    rc
}
