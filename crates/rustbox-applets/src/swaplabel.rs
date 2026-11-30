// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, uuid_parse,
    uuid_unparse_lower,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SWAP_UUID_OFFSET: i64 = 1024 + 12;
const SWAP_LABEL_OFFSET: i64 = 1024 + 28;
const SWAP_MIN_SIZE: i64 = 10 * 4096;

const SPECS: [OptSpec<'static>; 4] = [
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
    OptSpec {
        long: "label",
        short: Some(b'L'),
        arg_kind: OptArgKind::Required,
        val: b'L' as i32,
    },
    OptSpec {
        long: "uuid",
        short: Some(b'U'),
        arg_kind: OptArgKind::Required,
        val: b'U' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <device>\n\nDisplay or change the label or UUID of a swap area.\n\nOptions:\n -L, --label <label> specify a new label\n -U, --uuid <uuid>   specify a new uuid\n\n -h, --help          display this help\n -V, --version       display version\n\nFor more details see swaplabel(8).\n",
    );
    out
}

enum ProbeOutcome {
    V1 { label: Vec<u8>, uuid: [u8; 16] },
    UnsupportedV0,
    Invalid,
    IoErr(i32),
}

fn probe_swap(devname: &[u8], sys: &mut dyn Sys) -> ProbeOutcome {
    let fd = match sys.open_file_read(devname) {
        Ok(fd) => fd,
        Err(e) => return ProbeOutcome::IoErr(e),
    };
    let size = match sys.fstat_fd(fd) {
        Ok(st) => {
            if (st.mode & 0o170000) == 0o060000 {
                sys.lseek_end(fd).unwrap_or(st.size)
            } else {
                st.size
            }
        }
        Err(e) => {
            let _ = sys.close_fd(fd);
            return ProbeOutcome::IoErr(e);
        }
    };
    if size < SWAP_MIN_SIZE {
        let _ = sys.close_fd(fd);
        return ProbeOutcome::Invalid;
    }

    let mut toi = [0u8; 8];
    if let Ok(8) = sys.pread_fd(fd, &mut toi, 0) {
        if &toi == b"\xed\xc3\x02\xe9\x98\x56\xe5\x0c" {
            let _ = sys.close_fd(fd);
            return ProbeOutcome::Invalid;
        }
    }

    let mut matched_v0 = false;
    let mut matched_v1 = false;
    let mut sig = [0u8; 10];
    for pagesize in [4096i64, 8192, 16384, 32768, 65536] {
        let off = pagesize - 10;
        if off + 10 > size {
            continue;
        }
        if let Ok(10) = sys.pread_fd(fd, &mut sig, off) {
            if &sig == b"SWAPSPACE2" {
                matched_v1 = true;
                break;
            }
            if &sig == b"SWAP-SPACE" {
                matched_v0 = true;
                break;
            }
        }
    }

    if matched_v0 {
        let _ = sys.close_fd(fd);
        return ProbeOutcome::UnsupportedV0;
    }
    if !matched_v1 {
        let _ = sys.close_fd(fd);
        return ProbeOutcome::Invalid;
    }

    let mut hdr = [0u8; 512];
    let n = match sys.pread_fd(fd, &mut hdr, 1024) {
        Ok(n) => n,
        Err(e) => {
            let _ = sys.close_fd(fd);
            return ProbeOutcome::IoErr(e);
        }
    };
    let _ = sys.close_fd(fd);
    if n < 512 {
        return ProbeOutcome::Invalid;
    }

    let ver_le = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let ver_be = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let last_page = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if (ver_le != 1 && ver_be != 1) || last_page == 0 {
        return ProbeOutcome::Invalid;
    }

    // Sanity check matching libblkid swap_set_info padding[32..34] == 0
    // swap_header_v1_2 without bootbits: version(4)+lastpage(4)+nr_badpages(4)+uuid(16)+volume(16) = 44;
    // padding[32] is at byte 44 + 32*4 = 172..180
    let pad32 = u32::from_le_bytes([hdr[172], hdr[173], hdr[174], hdr[175]]);
    let pad33 = u32::from_le_bytes([hdr[176], hdr[177], hdr[178], hdr[179]]);
    let mut uuid = [0u8; 16];
    let mut label = Vec::new();
    if pad32 == 0 && pad33 == 0 {
        uuid.copy_from_slice(&hdr[12..28]);
        let vol = &hdr[28..44];
        let end = vol.iter().position(|&b| b == 0).unwrap_or(vol.len());
        label.extend_from_slice(&vol[..end]);
    }
    ProbeOutcome::V1 { label, uuid }
}

fn change_info(
    program_name: &[u8],
    devname: &[u8],
    label: Option<&[u8]>,
    uuid: Option<&[u8]>,
    sys: &mut dyn Sys,
) -> i32 {
    let fd = match sys.open_file_rdwr(devname) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot open "[..]);
            msg.extend_from_slice(devname);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    if let Some(u) = uuid {
        match uuid_parse(u) {
            None => {
                let mut msg = Vec::from(&b"failed to parse UUID: "[..]);
                msg.extend_from_slice(u);
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            }
            Some(bytes) => {
                if let Err(errno) = sys.lseek_set(fd, SWAP_UUID_OFFSET) {
                    let _ = sys.close_fd(fd);
                    let mut msg = devname.to_vec();
                    msg.extend_from_slice(b": failed to seek to swap UUID");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                    return 1;
                }
                if let Err(errno) = sys.write_fd(fd, &bytes) {
                    let _ = sys.close_fd(fd);
                    let mut msg = devname.to_vec();
                    msg.extend_from_slice(b": failed to write UUID");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                    return 1;
                }
            }
        }
    }

    if let Some(l) = label {
        if let Err(errno) = sys.lseek_set(fd, SWAP_LABEL_OFFSET) {
            let _ = sys.close_fd(fd);
            let mut msg = devname.to_vec();
            msg.extend_from_slice(b": failed to seek to swap label ");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
        let mut newlabel = [0u8; 16];
        let copy_len = l.len().min(15);
        newlabel[..copy_len].copy_from_slice(&l[..copy_len]);
        if l.len() > copy_len {
            let mut msg = Vec::from(&b"label is too long. Truncating it to '"[..]);
            msg.extend_from_slice(&newlabel[..copy_len]);
            msg.push(b'\'');
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        }
        if let Err(errno) = sys.write_fd(fd, &newlabel) {
            let _ = sys.close_fd(fd);
            let mut msg = devname.to_vec();
            msg.extend_from_slice(b": failed to write label");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    }

    if let Err(errno) = sys.close_fd(fd) {
        let mut msg = Vec::from(&b"write failed: "[..]);
        msg.extend_from_slice(devname);
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 1;
    }
    0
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

    let mut label: Option<&[u8]> = None;
    let mut uuid: Option<&[u8]> = None;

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
            OptEvent::Option { val, arg } => match val {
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
                x if x == b'L' as i32 => label = arg,
                x if x == b'U' as i32 => uuid = arg,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let devname = parsed.operands[0];
    match probe_swap(devname, sys) {
        ProbeOutcome::IoErr(errno) => {
            let mut msg = devname.to_vec();
            msg.extend_from_slice(b": unable to probe device");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            1
        }
        ProbeOutcome::UnsupportedV0 => {
            let mut msg = devname.to_vec();
            msg.extend_from_slice(b": unsupported swap version '0'");
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            1
        }
        ProbeOutcome::Invalid => {
            let mut msg = devname.to_vec();
            msg.extend_from_slice(b": not a valid swap partition");
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            1
        }
        ProbeOutcome::V1 { label: cur_lbl, uuid: cur_uuid } => {
            if label.is_some() || uuid.is_some() {
                change_info(program_name, devname, label, uuid, sys)
            } else {
                let mut out = Vec::new();
                if !cur_lbl.is_empty() {
                    out.extend_from_slice(b"LABEL: ");
                    out.extend_from_slice(&cur_lbl);
                    out.push(b'\n');
                }
                if cur_uuid != [0u8; 16] {
                    out.extend_from_slice(b"UUID:  ");
                    out.extend_from_slice(&uuid_unparse_lower(&cur_uuid));
                    out.push(b'\n');
                }
                match write_stdout_checked(sys, program_name, &out, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                }
            }
        }
    }
}
