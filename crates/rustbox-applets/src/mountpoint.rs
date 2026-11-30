// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::mode::{linux_major, linux_minor};
use rustbox_core::util_linux::{format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const MOUNTPOINT_EXIT_NOMNT: i32 = 32;
const OPT_NOFOLLOW: i32 = 256;
const OPT_SHOW: i32 = 257;

const SPECS: [OptSpec<'static>; 7] = [
    OptSpec {
        long: "quiet",
        short: Some(b'q'),
        arg_kind: OptArgKind::None,
        val: b'q' as i32,
    },
    OptSpec {
        long: "nofollow",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_NOFOLLOW,
    },
    OptSpec {
        long: "fs-devno",
        short: Some(b'd'),
        arg_kind: OptArgKind::None,
        val: b'd' as i32,
    },
    OptSpec {
        long: "devno",
        short: Some(b'x'),
        arg_kind: OptArgKind::None,
        val: b'x' as i32,
    },
    OptSpec {
        long: "show",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_SHOW,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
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
    out.extend_from_slice(b" [-qd] /path/to/directory\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" -x /dev/device\n\nCheck whether a directory or file is a mountpoint.\n\nOptions:\n -q, --quiet        quiet mode - don't print anything\n     --nofollow     do not follow symlink\n -d, --fs-devno     print maj:min device number of the filesystem\n -x, --devno        print maj:min device number of the block device\n     --show         print mountpoint for given path\n\n -h, --help         display this help\n -V, --version      display version\n\nFor more details see mountpoint(1).\n",
    );
    out
}

fn unescape_mount_field(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0usize;
    while i < field.len() {
        if field[i] == b'\\'
            && i + 3 < field.len()
            && (b'0'..=b'3').contains(&field[i + 1])
            && (b'0'..=b'7').contains(&field[i + 2])
            && (b'0'..=b'7').contains(&field[i + 3])
        {
            let v = ((field[i + 1] - b'0') << 6)
                | ((field[i + 2] - b'0') << 3)
                | (field[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(field[i]);
            i += 1;
        }
    }
    out
}

fn canonicalize_existing_path(path: &[u8], sys: &dyn Sys) -> Result<Vec<u8>, i32> {
    let mut abs = if path.starts_with(b"/") {
        path.to_vec()
    } else {
        let mut cwd = sys.getcwd()?;
        if !cwd.ends_with(b"/") {
            cwd.push(b'/');
        }
        cwd.extend_from_slice(path);
        cwd
    };

    for _ in 0..40 {
        let mut resolved = Vec::new();
        let parts: Vec<&[u8]> = abs
            .split(|&b| b == b'/')
            .filter(|s| !s.is_empty() && *s != b".")
            .collect();
        let mut expanded = false;
        for (idx, part) in parts.iter().enumerate() {
            if *part == b".." {
                if let Some(pos) = resolved.iter().rposition(|&b| b == b'/') {
                    resolved.truncate(pos);
                }
                continue;
            }
            resolved.push(b'/');
            resolved.extend_from_slice(part);
            if let Ok(target) = sys.readlink(&resolved) {
                let mut next = if target.starts_with(b"/") {
                    target
                } else {
                    let parent = match resolved.iter().rposition(|&b| b == b'/') {
                        Some(0) | None => b"/".to_vec(),
                        Some(p) => resolved[..p].to_vec(),
                    };
                    let mut joined = parent;
                    if !joined.ends_with(b"/") {
                        joined.push(b'/');
                    }
                    joined.extend_from_slice(&target);
                    joined
                };
                for rem in &parts[idx + 1..] {
                    next.push(b'/');
                    next.extend_from_slice(rem);
                }
                abs = next;
                expanded = true;
                break;
            }
        }
        if !expanded {
            if resolved.is_empty() {
                resolved.push(b'/');
            }
            return Ok(resolved);
        }
    }
    Err(40)
}

fn dir_to_device(
    path: &[u8],
    st_dev: u64,
    st_ino: u64,
    sys: &dyn Sys,
) -> Result<Option<(u32, u32)>, i32> {
    let canon = canonicalize_existing_path(path, sys).unwrap_or_else(|_| path.to_vec());
    if let Ok(mountinfo) = sys.read_file(b"/proc/self/mountinfo") {
        for line in mountinfo.split(|&b| b == b'\n').rev() {
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split(|&b| b == b' ');
            let _id = fields.next();
            let _parent = fields.next();
            let Some(majmin) = fields.next() else {
                continue;
            };
            let _root = fields.next();
            let Some(raw_target) = fields.next() else {
                continue;
            };
            let target = unescape_mount_field(raw_target);
            if target == canon {
                if let Some(colon) = majmin.iter().position(|&b| b == b':') {
                    if let (Ok(maj_s), Ok(min_s)) = (
                        core::str::from_utf8(&majmin[..colon]),
                        core::str::from_utf8(&majmin[colon + 1..]),
                    ) {
                        if let (Ok(maj), Ok(min)) = (maj_s.parse::<u32>(), min_s.parse::<u32>()) {
                            return Ok(Some((maj, min)));
                        }
                    }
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

    let mut quiet = false;
    let mut nofollow = false;
    let mut fs_devno = false;
    let mut dev_devno = false;
    let mut show = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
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
