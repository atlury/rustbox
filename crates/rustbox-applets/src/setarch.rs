// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_hex_s32_or_err,
    parse_ul_pid_or_err, pers_clear_opt, pers_combine, pers_options, pers_type,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const UNAME26: u32 = 0x0002_0000;
const ADDR_NO_RANDOMIZE: u32 = 0x0004_0000;
const FDPIC_FUNCPTRS: u32 = 0x0008_0000;
const MMAP_PAGE_ZERO: u32 = 0x0010_0000;
const ADDR_COMPAT_LAYOUT: u32 = 0x0020_0000;
const READ_IMPLIES_EXEC: u32 = 0x0040_0000;
const ADDR_LIMIT_32BIT: u32 = 0x0080_0000;
const SHORT_INODE: u32 = 0x0100_0000;
const WHOLE_SECONDS: u32 = 0x0200_0000;
const STICKY_TIMEOUTS: u32 = 0x0400_0000;
const ADDR_LIMIT_3GB: u32 = 0x0800_0000;

const PER_LINUX: u32 = 0x0000;
const PER_LINUX_32BIT: u32 = PER_LINUX | ADDR_LIMIT_32BIT;
const PER_LINUX_FDPIC: u32 = PER_LINUX | FDPIC_FUNCPTRS;
const PER_SVR4: u32 = 0x0001 | STICKY_TIMEOUTS | MMAP_PAGE_ZERO;
const PER_SVR3: u32 = 0x0002 | STICKY_TIMEOUTS | SHORT_INODE;
const PER_SCOSVR3: u32 = 0x0003 | STICKY_TIMEOUTS | WHOLE_SECONDS | SHORT_INODE;
const PER_OSR5: u32 = 0x0003 | STICKY_TIMEOUTS | WHOLE_SECONDS;
const PER_WYSEV386: u32 = 0x0004 | STICKY_TIMEOUTS | SHORT_INODE;
const PER_ISCR4: u32 = 0x0005 | STICKY_TIMEOUTS;
const PER_BSD: u32 = 0x0006;
const PER_SUNOS: u32 = 0x0006 | STICKY_TIMEOUTS;
const PER_XENIX: u32 = 0x0007 | STICKY_TIMEOUTS | SHORT_INODE;
const PER_LINUX32: u32 = 0x0008;
const PER_LINUX32_3GB: u32 = PER_LINUX32 | ADDR_LIMIT_3GB;
const PER_IRIX32: u32 = 0x0009 | STICKY_TIMEOUTS;
const PER_IRIXN32: u32 = 0x000a | STICKY_TIMEOUTS;
const PER_IRIX64: u32 = 0x000b | STICKY_TIMEOUTS;
const PER_RISCOS: u32 = 0x000c;
const PER_SOLARIS: u32 = 0x000d | STICKY_TIMEOUTS;
const PER_UW7: u32 = 0x000e | STICKY_TIMEOUTS | MMAP_PAGE_ZERO;
const PER_OSF4: u32 = 0x000f;
const PER_HPUX: u32 = 0x0010;

const ALL_PERSONALITIES: [(u32, &str); 22] = [
    (PER_LINUX, "PER_LINUX"),
    (PER_LINUX_32BIT, "PER_LINUX_32BIT"),
    (PER_LINUX_FDPIC, "PER_LINUX_FDPIC"),
    (PER_SVR4, "PER_SVR4"),
    (PER_SVR3, "PER_SVR3"),
    (PER_SCOSVR3, "PER_SCOSVR3"),
    (PER_OSR5, "PER_OSR5"),
    (PER_WYSEV386, "PER_WYSEV386"),
    (PER_ISCR4, "PER_ISCR4"),
    (PER_BSD, "PER_BSD"),
    (PER_SUNOS, "PER_SUNOS"),
    (PER_XENIX, "PER_XENIX"),
    (PER_LINUX32, "PER_LINUX32"),
    (PER_LINUX32_3GB, "PER_LINUX32_3GB"),
    (PER_IRIX32, "PER_IRIX32"),
    (PER_IRIXN32, "PER_IRIXN32"),
    (PER_IRIX64, "PER_IRIX64"),
    (PER_RISCOS, "PER_RISCOS"),
    (PER_SOLARIS, "PER_SOLARIS"),
    (PER_UW7, "PER_UW7"),
    (PER_OSF4, "PER_OSF4"),
    (PER_HPUX, "PER_HPUX"),
];

const ALL_OPTIONS: [(u32, &str); 11] = [
    (UNAME26, "UNAME26"),
    (ADDR_NO_RANDOMIZE, "ADDR_NO_RANDOMIZE"),
    (FDPIC_FUNCPTRS, "FDPIC_FUNCPTRS"),
    (MMAP_PAGE_ZERO, "MMAP_PAGE_ZERO"),
    (ADDR_COMPAT_LAYOUT, "ADDR_COMPAT_LAYOUT"),
    (READ_IMPLIES_EXEC, "READ_IMPLIES_EXEC"),
    (ADDR_LIMIT_32BIT, "ADDR_LIMIT_32BIT"),
    (SHORT_INODE, "SHORT_INODE"),
    (WHOLE_SECONDS, "WHOLE_SECONDS"),
    (STICKY_TIMEOUTS, "STICKY_TIMEOUTS"),
    (ADDR_LIMIT_3GB, "ADDR_LIMIT_3GB"),
];

const OPT_4GB: i32 = 128;
const OPT_UNAME26: i32 = 129;
const OPT_LIST: i32 = 130;
const OPT_SHOW: i32 = 131;

const SETARCH_SPECS: [OptSpec<'static>; 18] = [
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "addr-no-randomize", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "fdpic-funcptrs", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "mmap-page-zero", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "addr-compat-layout", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "read-implies-exec", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
    OptSpec { long: "32bit", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
    OptSpec { long: "short-inode", short: Some(b'I'), arg_kind: OptArgKind::None, val: b'I' as i32 },
    OptSpec { long: "whole-seconds", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "sticky-timeouts", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "3gb", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    OptSpec { long: "4gb", short: None, arg_kind: OptArgKind::None, val: OPT_4GB },
    OptSpec { long: "uname-2.6", short: None, arg_kind: OptArgKind::None, val: OPT_UNAME26 },
    OptSpec { long: "list", short: None, arg_kind: OptArgKind::None, val: OPT_LIST },
    OptSpec { long: "show", short: None, arg_kind: OptArgKind::Optional, val: OPT_SHOW },
    OptSpec { long: "pid", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
];

const WRAPPER_SPECS: [OptSpec<'static>; 15] = [
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "addr-no-randomize", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "fdpic-funcptrs", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "mmap-page-zero", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "addr-compat-layout", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "read-implies-exec", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
    OptSpec { long: "32bit", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
    OptSpec { long: "short-inode", short: Some(b'I'), arg_kind: OptArgKind::None, val: b'I' as i32 },
    OptSpec { long: "whole-seconds", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "sticky-timeouts", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "3gb", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    OptSpec { long: "4gb", short: None, arg_kind: OptArgKind::None, val: OPT_4GB },
    OptSpec { long: "uname-2.6", short: None, arg_kind: OptArgKind::None, val: OPT_UNAME26 },
];

struct ArchDomain {
    perval: u32,
    target_arch: Vec<u8>,
    result_arch: Option<&'static [u8]>,
}

fn push_domain(
    doms: &mut Vec<ArchDomain>,
    perval: u32,
    target_arch: &'static [u8],
    result_arch: Option<&'static [u8]>,
) {
    doms.push(ArchDomain {
        perval,
        target_arch: target_arch.to_vec(),
        result_arch,
    });
}

fn init_arch_domains(sys: &dyn Sys) -> Vec<ArchDomain> {
    let mut doms = Vec::new();
    push_domain(&mut doms, UNAME26, b"uname26", None);
    push_domain(&mut doms, PER_LINUX32, b"linux32", None);
    push_domain(&mut doms, PER_LINUX, b"linux64", None);

    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    {
        #[cfg(target_endian = "big")]
        {
            push_domain(&mut doms, PER_LINUX32, b"ppc32", Some(b"ppc"));
            push_domain(&mut doms, PER_LINUX32, b"ppc", Some(b"ppc"));
            push_domain(&mut doms, PER_LINUX, b"ppc64", Some(b"ppc64"));
            push_domain(&mut doms, PER_LINUX, b"ppc64pseries", Some(b"ppc64"));
            push_domain(&mut doms, PER_LINUX, b"ppc64iseries", Some(b"ppc64"));
        }
        #[cfg(target_endian = "little")]
        {
            push_domain(&mut doms, PER_LINUX32, b"ppc32", Some(b"ppcle"));
            push_domain(&mut doms, PER_LINUX32, b"ppc", Some(b"ppcle"));
            push_domain(&mut doms, PER_LINUX32, b"ppc32le", Some(b"ppcle"));
            push_domain(&mut doms, PER_LINUX32, b"ppcle", Some(b"ppcle"));
            push_domain(&mut doms, PER_LINUX, b"ppc64le", Some(b"ppc64le"));
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        push_domain(&mut doms, PER_LINUX32, b"i386", Some(b"i386"));
        push_domain(&mut doms, PER_LINUX32, b"i486", Some(b"i386"));
        push_domain(&mut doms, PER_LINUX32, b"i586", Some(b"i386"));
        push_domain(&mut doms, PER_LINUX32, b"i686", Some(b"i386"));
        push_domain(&mut doms, PER_LINUX32, b"athlon", Some(b"i386"));
        push_domain(&mut doms, PER_LINUX, b"x86_64", Some(b"x86_64"));
    }

    #[cfg(target_arch = "x86")]
    {
        push_domain(&mut doms, PER_LINUX, b"ia64", Some(b"ia64"));
    }

    #[cfg(target_arch = "s390x")]
    {
        push_domain(&mut doms, PER_LINUX32, b"s390", Some(b"s390"));
        push_domain(&mut doms, PER_LINUX, b"s390x", Some(b"s390x"));
    }

    #[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
    {
        push_domain(&mut doms, PER_LINUX32, b"sparc", Some(b"sparc"));
        push_domain(&mut doms, PER_LINUX32, b"sparc32bash", Some(b"sparc"));
        push_domain(&mut doms, PER_LINUX32, b"sparc32", Some(b"sparc"));
        push_domain(&mut doms, PER_LINUX, b"sparc64", Some(b"sparc64"));
    }

    #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
    {
        push_domain(&mut doms, PER_LINUX32, b"mips32", Some(b"mips"));
        push_domain(&mut doms, PER_LINUX32, b"mips", Some(b"mips"));
        push_domain(&mut doms, PER_LINUX, b"mips64", Some(b"mips64"));
    }

    #[cfg(target_arch = "loongarch64")]
    {
        push_domain(&mut doms, PER_LINUX, b"loongarch", Some(b"loongarch64"));
        push_domain(&mut doms, PER_LINUX, b"loongarch64", Some(b"loongarch64"));
    }

    #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
    {
        #[cfg(target_endian = "big")]
        {
            push_domain(&mut doms, PER_LINUX32, b"armv7b", Some(b"arm"));
            push_domain(&mut doms, PER_LINUX32, b"armv8b", Some(b"arm"));
        }
        #[cfg(target_endian = "little")]
        {
            push_domain(&mut doms, PER_LINUX32, b"armv7l", Some(b"arm"));
            push_domain(&mut doms, PER_LINUX32, b"armv8l", Some(b"arm"));
        }
        push_domain(&mut doms, PER_LINUX32, b"armh", Some(b"arm"));
        push_domain(&mut doms, PER_LINUX32, b"arm", Some(b"arm"));
        push_domain(&mut doms, PER_LINUX, b"arm64", Some(b"aarch64"));
        push_domain(&mut doms, PER_LINUX, b"aarch64", Some(b"aarch64"));
    }

    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    {
        push_domain(&mut doms, PER_LINUX32, b"riscv32", Some(b"riscv32"));
        push_domain(&mut doms, PER_LINUX32, b"rv32", Some(b"riscv32"));
        push_domain(&mut doms, PER_LINUX, b"riscv64", Some(b"riscv64"));
        push_domain(&mut doms, PER_LINUX, b"rv64", Some(b"riscv64"));
    }

    if let Ok(un) = sys.uname() {
        if !un.machine.is_empty() && !doms.iter().any(|d| d.target_arch == un.machine) {
            let per = if core::mem::size_of::<usize>() == 4 {
                PER_LINUX32
            } else {
                PER_LINUX
            };
            doms.push(ArchDomain {
                perval: per,
                target_arch: un.machine,
                result_arch: None,
            });
        }
    }

    doms
}

fn usage(program_name: &[u8], archwrapper: bool) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    if !archwrapper {
        out.extend_from_slice(b" [<arch>] [options] [<program> [<argument>...]]\n");
    } else {
        out.extend_from_slice(b" [options] [<program> [<argument>...]]\n");
    }
    out.extend_from_slice(
        b"\nChange the reported architecture and set personality flags.\n\nOptions:\n -B, --32bit              turns on ADDR_LIMIT_32BIT\n -F, --fdpic-funcptrs     makes function pointers point to descriptors\n -I, --short-inode        turns on SHORT_INODE\n -L, --addr-compat-layout changes the way virtual memory is allocated\n -R, --addr-no-randomize  disables randomization of the virtual address space\n -S, --whole-seconds      turns on WHOLE_SECONDS\n -T, --sticky-timeouts    turns on STICKY_TIMEOUTS\n -X, --read-implies-exec  turns on READ_IMPLIES_EXEC\n -Z, --mmap-page-zero     turns on MMAP_PAGE_ZERO\n -3, --3gb                limits the used address space to a maximum of 3 GB\n     --4gb                ignored (for backward compatibility only)\n     --uname-2.6          turns on UNAME26\n -v, --verbose            say what options are being switched on\n",
    );
    if !archwrapper {
        out.extend_from_slice(
            b"     --list               list settable architectures, and exit\n     --show[=personality] show current or specific personality and exit\n -p, --pid=PID            show the personality of the process using with --show\n",
        );
    }
    out.extend_from_slice(
        b"\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see setarch(8).\n",
    );
    out
}

fn show_personality(pers: i32) -> Vec<u8> {
    let p_u32 = pers as u32;
    for &(val, name) in &ALL_PERSONALITIES {
        if p_u32 == val {
            let mut out = name.as_bytes().to_vec();
            out.push(b'\n');
            return out;
        }
    }

    let mut opts = pers_options(p_u32);
    let dom = pers_type(p_u32);
    let mut out = Vec::new();
    let mut matched = false;
    for &(val, name) in &ALL_PERSONALITIES {
        if dom == val {
            out.extend_from_slice(name.as_bytes());
            matched = true;
            break;
        }
    }
    if !matched {
        out.extend_from_slice(format!("0x{dom:02x}").as_bytes());
    }

    if opts != 0 {
        out.extend_from_slice(b" (");
        for &(val, name) in &ALL_OPTIONS {
            if (opts & val) != 0 {
                out.extend_from_slice(name.as_bytes());
                opts = pers_clear_opt(opts, val);
                if opts != 0 {
                    out.push(b' ');
                }
            }
        }
        if opts != 0 {
            out.extend_from_slice(format!("0x{opts:08x}").as_bytes());
        }
        out.push(b')');
    }
    out.push(b'\n');
    out
}

fn show_current_personality(program_name: &[u8], sys: &mut dyn Sys) -> i32 {
    let pers = match sys.personality_syscall(0xffff_ffff) {
        Ok(p) if p >= 0 => p,
        Ok(_) => {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"Can not get current kernel personality", 22),
            );
            return 1;
        }
        Err(errno) => {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"Can not get current kernel personality", errno),
            );
            return 1;
        }
    };
    let text = show_personality(pers);
    if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
        0
    } else {
        1
    }
}

fn show_process_personality(program_name: &[u8], pid: i32, sys: &mut dyn Sys) -> i32 {
    let path = format!("/proc/{pid}/personality");
    let raw = match sys.read_file(path.as_bytes()) {
        Ok(b) => b,
        Err(errno) => {
            let msg = format!("Can not get the personality for process({pid})");
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    };
    let trimmed = raw
        .strip_suffix(b"\n")
        .unwrap_or(&raw)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| raw.strip_suffix(b"\n").unwrap_or(&raw));
    let pers = match parse_ul_hex_s32_or_err(program_name, trimmed, b"could not parse personality") {
        Ok(p) => p,
        Err(msg) => {
            emit_stderr(sys, &msg);
            return 1;
        }
    };
    let text = show_personality(pers);
    if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
        0
    } else {
        1
    }
}

fn verify_arch_domain(
    program_name: &[u8],
    doms: &[ArchDomain],
    target: &ArchDomain,
    wanted: &[u8],
    sys: &mut dyn Sys,
) -> bool {
    let Some(res_arch) = target.result_arch else {
        return true;
    };
    let Ok(un) = sys.uname() else {
        return true;
    };
    if un.machine == res_arch {
        return true;
    }
    if res_arch == b"i386" || res_arch == b"arm" {
        for dom in doms {
            if dom.result_arch == Some(res_arch) && dom.target_arch == un.machine {
                return true;
            }
        }
    }
    let msg = format!(
        "Kernel cannot set architecture to {}",
        String::from_utf8_lossy(wanted)
    );
    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
    false
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let short = short_program_name(program_name);
    let archwrapper = short != b"setarch";

    let mut arch: Option<&[u8]> = None;
    let mut options: u32 = 0;
    let mut verbose = false;
    let mut shell: Option<&[u8]> = None;
    let mut shell_arg: Option<&[u8]> = None;
    let mut do_show = false;
    let mut target_pid: Option<i32> = None;
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut out_prefix = Vec::new();

    let mut skip_opts = false;
    let opt_args: &[&[u8]] = if archwrapper {
        arch = Some(short);
        if short == b"sparc32bash" {
            shell = Some(b"/bin/bash");
            shell_arg = Some(b"");
            skip_opts = true;
        }
        args
    } else if !args.is_empty() && args[0].first() != Some(&b'-') {
        arch = Some(args[0]);
        &args[1..]
    } else {
        args
    };

    if !skip_opts {
        let locale = current_locale(sys);
        let specs: &[OptSpec<'_>] = if archwrapper {
            &WRAPPER_SPECS
        } else {
            &SETARCH_SPECS
        };
        let parsed = match parse_getopt_long(
            program_name,
            opt_args,
            specs,
            GetoptMode::StopAtFirstNonOpt,
            true,
            locale,
        ) {
            Ok(p) => p,
            Err(err) => {
                emit_stderr(sys, &err.stderr);
                return 1;
            }
        };

        for ev in &parsed.events {
            match *ev {
                OptEvent::Help => {
                    let text = usage(program_name, archwrapper);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                OptEvent::Version => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                OptEvent::Option { val, arg } => match val {
                    x if x == b'h' as i32 => {
                        let text = usage(program_name, archwrapper);
                        return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                            0
                        } else {
                            1
                        };
                    }
                    x if x == b'V' as i32 => {
                        let text = format_ul_version(program_name);
                        return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                            0
                        } else {
                            1
                        };
                    }
                    x if x == b'v' as i32 => verbose = true,
                    x if x == b'R' as i32 => {
                        options = pers_combine(options, ADDR_NO_RANDOMIZE);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on ADDR_NO_RANDOMIZE.\n");
                        }
                    }
                    x if x == b'F' as i32 => {
                        options = pers_combine(options, FDPIC_FUNCPTRS);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on FDPIC_FUNCPTRS.\n");
                        }
                    }
                    x if x == b'Z' as i32 => {
                        options = pers_combine(options, MMAP_PAGE_ZERO);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on MMAP_PAGE_ZERO.\n");
                        }
                    }
                    x if x == b'L' as i32 => {
                        options = pers_combine(options, ADDR_COMPAT_LAYOUT);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on ADDR_COMPAT_LAYOUT.\n");
                        }
                    }
                    x if x == b'X' as i32 => {
                        options = pers_combine(options, READ_IMPLIES_EXEC);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on READ_IMPLIES_EXEC.\n");
                        }
                    }
                    x if x == b'B' as i32 => {
                        options = pers_combine(options, ADDR_LIMIT_32BIT);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on ADDR_LIMIT_32BIT.\n");
                        }
                    }
                    x if x == b'I' as i32 => {
                        options = pers_combine(options, SHORT_INODE);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on SHORT_INODE.\n");
                        }
                    }
                    x if x == b'S' as i32 => {
                        options = pers_combine(options, WHOLE_SECONDS);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on WHOLE_SECONDS.\n");
                        }
                    }
                    x if x == b'T' as i32 => {
                        options = pers_combine(options, STICKY_TIMEOUTS);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on STICKY_TIMEOUTS.\n");
                        }
                    }
                    x if x == b'3' as i32 => {
                        options = pers_combine(options, ADDR_LIMIT_3GB);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on ADDR_LIMIT_3GB.\n");
                        }
                    }
                    OPT_4GB => {}
                    OPT_UNAME26 => {
                        options = pers_combine(options, UNAME26);
                        if verbose {
                            out_prefix.extend_from_slice(b"Switching on UNAME26.\n");
                        }
                    }
                    OPT_LIST => {
                        let doms = init_arch_domains(sys);
                        let mut text = out_prefix;
                        for d in &doms {
                            text.extend_from_slice(&d.target_arch);
                            text.push(b'\n');
                        }
                        return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                            0
                        } else {
                            1
                        };
                    }
                    x if x == b'p' as i32 => {
                        let p = match parse_ul_pid_or_err(
                            program_name,
                            arg.unwrap_or_default(),
                            b"invalid PID argument",
                        ) {
                            Ok(v) => v,
                            Err(msg) => {
                                emit_stderr(sys, &msg);
                                return 1;
                            }
                        };
                        target_pid = Some(p);
                    }
                    OPT_SHOW => match arg {
                        None => do_show = true,
                        Some(b"current") => {
                            if !out_prefix.is_empty()
                                && write_stdout_checked(sys, program_name, &out_prefix, 1).is_err()
                            {
                                return 1;
                            }
                            return show_current_personality(program_name, sys);
                        }
                        Some(val) => {
                            let p = match parse_ul_hex_s32_or_err(
                                program_name,
                                val,
                                b"could not parse personality",
                            ) {
                                Ok(v) => v,
                                Err(msg) => {
                                    emit_stderr(sys, &msg);
                                    return 1;
                                }
                            };
                            let mut text = out_prefix;
                            text.extend_from_slice(&show_personality(p));
                            return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                                0
                            } else {
                                1
                            };
                        }
                    },
                    _ => return 1,
                },
            }
        }
        operands = parsed.operands;

        if do_show {
            if !out_prefix.is_empty()
                && write_stdout_checked(sys, program_name, &out_prefix, 1).is_err()
            {
                return 1;
            }
            return match target_pid {
                Some(pid) => show_process_personality(program_name, pid, sys),
                None => show_current_personality(program_name, sys),
            };
        }
        if target_pid.is_some() {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"use -p/--pid option with --show option"),
            );
            return 1;
        }
        if arch.is_none() && options == 0 {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    b"no architecture argument or personality flags specified",
                ),
            );
            return 1;
        }
    }

    let mut doms = Vec::new();
    let mut target_idx: Option<usize> = None;
    let mut pers_value: u32 = 0;
    if let Some(a) = arch {
        doms = init_arch_domains(sys);
        target_idx = doms.iter().position(|d| d.target_arch == a);
        let Some(idx) = target_idx else {
            let msg = format!("{}: Unrecognized architecture", String::from_utf8_lossy(a));
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            return 1;
        };
        pers_value = doms[idx].perval;
    }

    pers_value = pers_combine(pers_value, options);

    let first_try = sys.personality_syscall(u64::from(pers_value));
    if matches!(first_try, Err(_) | Ok(..0)) {
        if let Err(errno) = sys.personality_syscall(u64::from(pers_value)) {
            let msg = format!(
                "failed to set personality to {}",
                String::from_utf8_lossy(arch.unwrap_or(b"(null)"))
            );
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    }

    if let (Some(a), Some(idx)) = (arch, target_idx) {
        if !verify_arch_domain(program_name, &doms, &doms[idx], a, sys) {
            return 1;
        }
    }

    if shell.is_none() && operands.is_empty() {
        shell = Some(b"/bin/sh");
        shell_arg = Some(b"-sh");
    }
    if verbose {
        let cmd_disp = shell.unwrap_or_else(|| operands[0]);
        out_prefix.extend_from_slice(
            format!("Execute command `{}'.\n", String::from_utf8_lossy(cmd_disp)).as_bytes(),
        );
    }
    if !out_prefix.is_empty() {
        let _ = sys.write_stdout(&out_prefix);
        let _ = sys.flush_stdout();
    }

    if let (Some(sh), Some(sh_arg)) = (shell, shell_arg) {
        let errno = sys.execv_direct(sh, &[sh_arg]);
        let (status, msg) = format_ul_errexec(program_name, sh, errno);
        emit_stderr(sys, &msg);
        return status;
    }

    let cmd = operands[0];
    let errno = sys.execvp(cmd, &operands);
    let (status, msg) = format_ul_errexec(program_name, cmd, errno);
    emit_stderr(sys, &msg);
    status
}
