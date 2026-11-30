// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

const ARG_NONE: u8 = 0;
const ARG_USHRT: u8 = 1;
const ARG_INT: u8 = 2;
const ARG_UINT: u8 = 3;
const ARG_LONG: u8 = 4;
const ARG_ULONG: u8 = 5;
const ARG_LLONG: u8 = 6;
const ARG_ULLONG: u8 = 7;

const FL_NOPTR: u8 = 1;
const FL_NOREAD: u8 = 2;

const BLKROSET: u64 = 0x125d;
const BLKROGET: u64 = 0x125e;
const BLKRRPART: u64 = 0x125f;
const BLKGETSIZE: u64 = 0x1260;
const BLKFLSBUF: u64 = 0x1261;
const BLKRASET: u64 = 0x1262;
const BLKRAGET: u64 = 0x1263;
const BLKFRASET: u64 = 0x1264;
const BLKFRAGET: u64 = 0x1265;
const BLKSECTGET: u64 = 0x1267;
const BLKSSZGET: u64 = 0x1268;
const BLKBSZGET: u64 = 0x8008_1270;
const BLKBSZSET: u64 = 0x4008_1271;
const BLKGETSIZE64: u64 = 0x8008_1272;
const BLKIOMIN: u64 = 0x1278;
const BLKIOOPT: u64 = 0x1279;
const BLKALIGNOFF: u64 = 0x127a;
const BLKPBSZGET: u64 = 0x127b;
const BLKDISCARDZEROES: u64 = 0x127c;
const BLKGETDISKSEQ: u64 = 0x8008_1280;
const BLKGETZONESZ: u64 = 0x8004_1284;

struct BdCmd {
    name: &'static [u8],
    ioc: u64,
    ioc_name: &'static [u8],
    arg_name: &'static [u8],
    arg_type: u8,
    arg_val: i64,
    flags: u8,
}

const BDC_CMDS: [BdCmd; 23] = [
    BdCmd {
        name: b"--getsz",
        ioc: BLKGETSIZE64,
        ioc_name: b"BLKGETSIZE64",
        arg_name: b"",
        arg_type: ARG_ULLONG,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--setro",
        ioc: BLKROSET,
        ioc_name: b"BLKROSET",
        arg_name: b"",
        arg_type: ARG_INT,
        arg_val: 1,
        flags: FL_NOREAD,
    },
    BdCmd {
        name: b"--setrw",
        ioc: BLKROSET,
        ioc_name: b"BLKROSET",
        arg_name: b"",
        arg_type: ARG_INT,
        arg_val: 0,
        flags: FL_NOREAD,
    },
    BdCmd {
        name: b"--getro",
        ioc: BLKROGET,
        ioc_name: b"BLKROGET",
        arg_name: b"",
        arg_type: ARG_INT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getdiscardzeroes",
        ioc: BLKDISCARDZEROES,
        ioc_name: b"BLKDISCARDZEROES",
        arg_name: b"",
        arg_type: ARG_UINT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getss",
        ioc: BLKSSZGET,
        ioc_name: b"BLKSSZGET",
        arg_name: b"",
        arg_type: ARG_INT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getpbsz",
        ioc: BLKPBSZGET,
        ioc_name: b"BLKPBSZGET",
        arg_name: b"",
        arg_type: ARG_UINT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getiomin",
        ioc: BLKIOMIN,
        ioc_name: b"BLKIOMIN",
        arg_name: b"",
        arg_type: ARG_UINT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getioopt",
        ioc: BLKIOOPT,
        ioc_name: b"BLKIOOPT",
        arg_name: b"",
        arg_type: ARG_UINT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getalignoff",
        ioc: BLKALIGNOFF,
        ioc_name: b"BLKALIGNOFF",
        arg_name: b"",
        arg_type: ARG_INT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getmaxsect",
        ioc: BLKSECTGET,
        ioc_name: b"BLKSECTGET",
        arg_name: b"",
        arg_type: ARG_USHRT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getbsz",
        ioc: BLKBSZGET,
        ioc_name: b"BLKBSZGET",
        arg_name: b"",
        arg_type: ARG_INT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--setbsz",
        ioc: BLKBSZSET,
        ioc_name: b"BLKBSZSET",
        arg_name: b"<bytes>",
        arg_type: ARG_INT,
        arg_val: 0,
        flags: FL_NOREAD,
    },
    BdCmd {
        name: b"--getsize",
        ioc: BLKGETSIZE,
        ioc_name: b"BLKGETSIZE",
        arg_name: b"",
        arg_type: ARG_ULONG,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getsize64",
        ioc: BLKGETSIZE64,
        ioc_name: b"BLKGETSIZE64",
        arg_name: b"",
        arg_type: ARG_ULLONG,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--setra",
        ioc: BLKRASET,
        ioc_name: b"BLKRASET",
        arg_name: b"<sectors>",
        arg_type: ARG_INT,
        arg_val: 0,
        flags: FL_NOPTR | FL_NOREAD,
    },
    BdCmd {
        name: b"--getra",
        ioc: BLKRAGET,
        ioc_name: b"BLKRAGET",
        arg_name: b"",
        arg_type: ARG_LONG,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--setfra",
        ioc: BLKFRASET,
        ioc_name: b"BLKFRASET",
        arg_name: b"<sectors>",
        arg_type: ARG_INT,
        arg_val: 0,
        flags: FL_NOPTR | FL_NOREAD,
    },
    BdCmd {
        name: b"--getfra",
        ioc: BLKFRAGET,
        ioc_name: b"BLKFRAGET",
        arg_name: b"",
        arg_type: ARG_LONG,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getdiskseq",
        ioc: BLKGETDISKSEQ,
        ioc_name: b"BLKGETDISKSEQ",
        arg_name: b"",
        arg_type: ARG_ULLONG,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--getzonesz",
        ioc: BLKGETZONESZ,
        ioc_name: b"BLKGETZONESZ",
        arg_name: b"",
        arg_type: ARG_UINT,
        arg_val: -1,
        flags: 0,
    },
    BdCmd {
        name: b"--flushbufs",
        ioc: BLKFLSBUF,
        ioc_name: b"BLKFLSBUF",
        arg_name: b"",
        arg_type: ARG_NONE,
        arg_val: 0,
        flags: 0,
    },
    BdCmd {
        name: b"--rereadpt",
        ioc: BLKRRPART,
        ioc_name: b"BLKRRPART",
        arg_name: b"",
        arg_type: ARG_NONE,
        arg_val: 0,
        flags: 0,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [-v|-q] commands devices\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" --report [devices]\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" -h|-V\n\nCall block device ioctls from the command line.\n\nOptions:\n -q             quiet mode\n -v             verbose mode\n     --report   print report for specified (or all) devices\n\n -h, --help     display this help\n -V, --version  display version\n\nAvailable commands:\n --getsz                   get size in 512-byte sectors\n --setro                   set read-only\n --setrw                   set read-write\n --getro                   get read-only\n --getdiscardzeroes        get discard zeroes support status\n --getss                   get logical block (sector) size\n --getpbsz                 get physical block (sector) size\n --getiomin                get minimum I/O size\n --getioopt                get optimal I/O size\n --getalignoff             get alignment offset in bytes\n --getmaxsect              get max sectors per request\n --getbsz                  get blocksize\n --setbsz <bytes>          set blocksize on file descriptor opening the block device\n --getsize                 get 32-bit sector count (deprecated, use --getsz)\n --getsize64               get size in bytes\n --setra <sectors>         set readahead\n --getra                   get readahead\n --setfra <sectors>        set filesystem readahead\n --getfra                  get filesystem readahead\n --getdiskseq              get disk sequence number\n --getzonesz               get zone size\n --flushbufs               flush buffers\n --rereadpt                reread partition table\n\nFor more details see blockdev(8).\n",
    );
    out
}

fn find_cmd(name: &[u8]) -> Option<usize> {
    BDC_CMDS.iter().position(|c| c.name == name)
}

fn report_device(program_name: &[u8], dev: &[u8], quiet: bool, sys: &mut dyn Sys) -> i32 {
    let fd = match sys.open_ro_flags(dev, true) {
        Ok(fd) => fd,
        Err(errno) => {
            if !quiet {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(dev);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            }
            return 1;
        }
    };

    let ro = sys.blockdev_ioctl_typed(fd, BLKROGET, ARG_INT, 0, false);
    let ra = sys.blockdev_ioctl_typed(fd, BLKRAGET, ARG_LONG, 0, false);
    let ssz = sys.blockdev_ioctl_typed(fd, BLKSSZGET, ARG_INT, 0, false);
    let bsz = sys.blockdev_ioctl_typed(fd, BLKBSZGET, ARG_INT, 0, false);
    let sz = sys.blkdev_get_size_bytes(fd);
    let _ = sys.close_fd(fd);

    let (Ok(ro), Ok(ra), Ok(ssz), Ok(bsz), Ok(bytes)) = (ro, ra, ssz, bsz, sz) else {
        if !quiet {
            let mut msg = b"ioctl error on ".to_vec();
            msg.extend_from_slice(dev);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        }
        return 1;
    };

    let line = format!(
        "{:<5} {:>4} {:>5} {:>5} {:>15} {:>15}   {}\n",
        if ro != 0 { "ro" } else { "rw" },
        ra,
        ssz,
        bsz,
        0u64,
        bytes,
        String::from_utf8_lossy(dev)
    );
    let _ = sys.write_stdout(line.as_bytes());
    0
}

fn do_commands(program_name: &[u8], args: &[&[u8]], fd: i32, dev: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut verbose = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if !arg.starts_with(b"-") {
            break;
        }
        if arg == b"-v" {
            verbose = true;
            i += 1;
            continue;
        }
        if arg == b"-q" {
            verbose = false;
            i += 1;
            continue;
        }
        let Some(cmd_idx) = find_cmd(arg) else {
            let mut msg = b"Unknown command: ".to_vec();
            msg.extend_from_slice(arg);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        };
        let cmd = &BDC_CMDS[cmd_idx];
        let mut init_val = cmd.arg_val;
        if !cmd.arg_name.is_empty() {
            if i + 1 >= args.len() {
                emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
                emit_stderr(sys, &format_ul_try_help(program_name));
                return 1;
            }
            i += 1;
            match parse_ul_s32_or_err(program_name, args[i], b"failed to parse number") {
                Ok(v) => init_val = i64::from(v),
                Err(e) => {
                    emit_stderr(sys, &e);
                    return 1;
                }
            }
        }

        let res = sys.blockdev_ioctl_typed(
            fd,
            cmd.ioc,
            cmd.arg_type,
            init_val,
            (cmd.flags & FL_NOPTR) != 0,
        );
        match res {
            Ok(out_val) => {
                if verbose {
                    let mut line = Vec::new();
                    if cmd.name == b"--getsz" {
                        line.extend_from_slice(format!("{}\n", out_val >> 9).as_bytes());
                    } else if (cmd.flags & FL_NOREAD) == 0 && cmd.arg_type != ARG_NONE {
                        let printed = if cmd.arg_type == ARG_INT {
                            format!("{}\n", out_val as i32)
                        } else if cmd.arg_type == ARG_LONG || cmd.arg_type == ARG_LLONG {
                            format!("{}\n", out_val as i64)
                        } else {
                            format!("{out_val}\n")
                        };
                        line.extend_from_slice(printed.as_bytes());
                    } else {
                        let _ = dev;
                    }
                    if !line.is_empty() {
                        let _ = sys.write_stdout(&line);
                    }
                } else if (cmd.flags & FL_NOREAD) == 0 && cmd.arg_type != ARG_NONE {
                    let printed = if cmd.name == b"--getsz" {
                        format!("{}\n", out_val >> 9)
                    } else if cmd.arg_type == ARG_INT {
                        format!("{}\n", out_val as i32)
                    } else if cmd.arg_type == ARG_LONG || cmd.arg_type == ARG_LLONG {
                        format!("{}\n", out_val as i64)
                    } else {
                        format!("{out_val}\n")
                    };
                    let _ = sys.write_stdout(printed.as_bytes());
                }
            }
            Err(errno) => {
                let mut msg = b"ioctl error on ".to_vec();
                msg.extend_from_slice(cmd.ioc_name);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        }
        i += 1;
    }
    0
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let first = args[0];
    if first == b"-V" || first == b"--version" {
        let text = format_ul_version(program_name);
        return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
            0
        } else {
            1
        };
    }
    if first == b"-h" || first == b"--help" {
        let text = help_text(program_name);
        return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
            0
        } else {
            1
        };
    }

    if first == b"--report" {
        let header = b"RO    RA   SSZ   BSZ        StartSec            Size   Device\n";
        if write_stdout_checked(sys, program_name, header, 1).is_err() {
            return 1;
        }
        let mut status = 0;
        if args.len() > 1 {
            for &dev in &args[1..] {
                status |= report_device(program_name, dev, false, sys);
            }
        } else if let Ok(parts) = sys.read_file(b"/proc/partitions") {
            for raw_line in parts.split(|&b| b == b'\n').skip(2) {
                let Ok(text) = core::str::from_utf8(raw_line) else {
                    continue;
                };
                let mut cols = text.split_ascii_whitespace();
                let (_maj, _min, _blk, Some(name)) = (cols.next(), cols.next(), cols.next(), cols.next()) else {
                    continue;
                };
                let mut dev = b"/dev/".to_vec();
                dev.extend_from_slice(name.as_bytes());
                status |= report_device(program_name, &dev, true, sys);
            }
        }
        let _ = sys.flush_stdout();
        return status;
    }

    // Find the first device operand (skipping command flags and their numeric arguments).
    let mut cmd_end = 0usize;
    while cmd_end < args.len() {
        let tok = args[cmd_end];
        if tok == b"-v" || tok == b"-q" {
            cmd_end += 1;
            continue;
        }
        if !tok.starts_with(b"-") {
            break;
        }
        if let Some(cmd_idx) = find_cmd(tok) {
            cmd_end += 1;
            if !BDC_CMDS[cmd_idx].arg_name.is_empty() {
                cmd_end = cmd_end.saturating_add(1).min(args.len());
            }
        } else {
            let mut msg = b"Unknown command: ".to_vec();
            msg.extend_from_slice(tok);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
    }

    if cmd_end >= args.len() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let cmd_slice = &args[..cmd_end];
    let devices = &args[cmd_end..];
    for &dev in devices {
        let fd = match sys.open_ro_flags(dev, true) {
            Ok(fd) => fd,
            Err(errno) => {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(dev);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        };
        let rc = do_commands(program_name, cmd_slice, fd, dev, sys);
        let _ = sys.close_fd(fd);
        if rc != 0 {
            return rc;
        }
    }
    let _ = sys.flush_stdout();
    0
}
