// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::mode::{linux_major, linux_minor};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_mountinfo_records,
};
use rustbox_sys::Sys;

use crate::common::{CanMode, canonicalize_path, current_locale, emit_stderr, write_stdout_checked};

const MOUNTPOINT_EXIT_NOMNT: i32 = 32;
const OPT_NOFOLLOW: i32 = 256;
const OPT_SHOW: i32 = 257;

const SPECS: [OptSpec<'static>; 7] = [
    OptSpec::flag("quiet", b'q'),
    OptSpec::long_flag("nofollow", OPT_NOFOLLOW),
    OptSpec::flag("fs-devno", b'd'),
    OptSpec::flag("devno", b'x'),
    OptSpec::long_flag("show", OPT_SHOW),
    OptSpec::flag("help", b'h'),
    OptSpec::flag("version", b'V'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    push_bytes!(out, b"\nUsage:\n ", short, b" [-qd] /path/to/directory\n ", short);
    out.extend_from_slice(
        b" -x /dev/device\n\nCheck whether a directory or file is a mountpoint.\n\nOptions:\n -q, --quiet        quiet mode - don't print anything\n     --nofollow     do not follow symlink\n -d, --fs-devno     print maj:min device number of the filesystem\n -x, --devno        print maj:min device number of the block device\n     --show         print mountpoint for given path\n\n -h, --help         display this help\n -V, --version      display version\n\nFor more details see mountpoint(1).\n",
    );
    out
}

fn dir_to_device(
    path: &[u8],
    st_dev: u64,
    st_ino: u64,
    sys: &dyn Sys,
) -> Result<Option<(u32, u32)>, i32> {
    let canon = canonicalize_path(path, CanMode::Existing, false, sys).unwrap_or_else(|_| path.to_vec());
    if let Ok(mountinfo) = sys.read_file(b"/proc/self/mountinfo") {
        for rec in parse_mountinfo_records(&mountinfo).into_iter().rev() {
            if rec.target == canon {
                if let Some(mm) = rec.dev_maj_min {
                    return Ok(Some(mm));
                }
            }
        }
        return Ok(None);
    }

    let mut parent = canon;
    if !parent.ends_with(b"/") {
        parent.push(b'/');
    }
    parent.extend_from_slice(b"..");
    let pst = sys.stat(&parent, true)?;
    if st_dev != pst.dev || st_ino == pst.ino {
        Ok(Some((linux_major(st_dev), linux_minor(st_dev))))
    } else {
        Ok(None)
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys
    );

    let mut quiet = false;
    let mut nofollow = false;
    let mut fs_devno = false;
    let mut dev_devno = false;
    let mut show = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_ul_version(program_name), 1);
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
                }
                x if x == b'V' as i32 => {
                    return crate::common::emit_stdout_exit(sys, program_name, &format_ul_version(program_name), 1);
                }
                x if x == b'q' as i32 => quiet = true,
                OPT_NOFOLLOW => nofollow = true,
                x if x == b'd' as i32 => fs_devno = true,
                x if x == b'x' as i32 => dev_devno = true,
                OPT_SHOW => show = true,
                _ => {}
            },
        }
    }

    if parsed.operands.len() != 1 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    if nofollow && dev_devno {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"--devno and --nofollow are mutually exclusive"),
        );
        return 1;
    }

    let path = parsed.operands[0];
    let st = match sys.stat(path, !nofollow) {
        Ok(st) => st,
        Err(errno) => {
            if !quiet {
                emit_stderr(sys, &format_ul_warn(program_name, path, errno));
            }
            return 1;
        }
    };

    if dev_devno {
        if (st.mode & 0o170000) != 0o060000 {
            if !quiet {
                let mut msg = path.to_vec();
                msg.extend_from_slice(b": not a block device");
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            }
            return MOUNTPOINT_EXIT_NOMNT;
        }
        let line = format!("{}:{}\n", linux_major(st.rdev), linux_minor(st.rdev));
        return match write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    if nofollow && (st.mode & 0o170000) == 0o120000 {
        if !quiet {
            let mut out = path.to_vec();
            out.extend_from_slice(b" is not a mountpoint\n");
            let _ = write_stdout_checked(sys, program_name, &out, 1);
        }
        return MOUNTPOINT_EXIT_NOMNT;
    }

    if show {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"--show is not supported on this system"),
        );
        return 1;
    }

    match dir_to_device(path, st.dev, st.ino, sys) {
        Err(errno) => {
            if !quiet {
                emit_stderr(sys, &format_ul_warn(program_name, path, errno));
            }
            1
        }
        Ok(None) => {
            if !quiet {
                let mut out = path.to_vec();
                out.extend_from_slice(b" is not a mountpoint\n");
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    return code;
                }
            }
            MOUNTPOINT_EXIT_NOMNT
        }
        Ok(Some((maj, min))) => {
            if fs_devno {
                let line = format!("{maj}:{min}\n");
                if let Err(code) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                    return code;
                }
            } else if !quiet {
                let mut out = path.to_vec();
                out.extend_from_slice(b" is a mountpoint\n");
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    return code;
                }
            }
            0
        }
    }
}
