// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{linux_major, linux_minor};
use rustbox_core::numfmt_scale::display_width;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::size::{SizeError, parse_unsigned_with_suffix};
use rustbox_sys::Sys;

use crate::common::{
    CanMode, canonicalize_path, current_locale, emit_stderr, is_posixly_correct,
    write_stdout_checked,
};

const NO_SYNC_VAL: i32 = 256;
const OUTPUT_VAL: i32 = 257;
const SYNC_VAL: i32 = 258;
const TOTAL_VAL: i32 = 259;

const SPECS: [OptSpec<'static>; 18] = [
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "block-size", short: Some(b'B'), arg_kind: OptArgKind::Required, val: b'B' as i32 },
    OptSpec { long: "human-readable", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "si", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "inodes", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "local", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "no-sync", short: None, arg_kind: OptArgKind::None, val: NO_SYNC_VAL },
    OptSpec { long: "output", short: None, arg_kind: OptArgKind::Optional, val: OUTPUT_VAL },
    OptSpec { long: "portability", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "sync", short: None, arg_kind: OptArgKind::None, val: SYNC_VAL },
    OptSpec { long: "total", short: None, arg_kind: OptArgKind::None, val: TOTAL_VAL },
    OptSpec { long: "type", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "print-type", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "exclude-type", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum DfCol {
    Source,
    Fstype,
    Itotal,
    Iused,
    Iavail,
    Ipcent,
    Size,
    Used,
    Avail,
    Pcent,
    File,
    Target,
}

impl DfCol {
    fn from_name(s: &[u8]) -> Option<Self> {
        match s {
            b"source" => Some(Self::Source),
            b"fstype" => Some(Self::Fstype),
            b"itotal" => Some(Self::Itotal),
            b"iused" => Some(Self::Iused),
            b"iavail" => Some(Self::Iavail),
            b"ipcent" => Some(Self::Ipcent),
            b"size" => Some(Self::Size),
            b"used" => Some(Self::Used),
            b"avail" => Some(Self::Avail),
            b"pcent" => Some(Self::Pcent),
            b"file" => Some(Self::File),
            b"target" => Some(Self::Target),
            _ => None,
        }
    }

    fn is_right_aligned(self) -> bool {
        !matches!(self, Self::Source | Self::Fstype | Self::File | Self::Target)
    }

    fn min_width(self) -> usize {
        match self {
            Self::Source => 14,
            Self::Fstype | Self::Pcent | Self::Ipcent => 4,
            Self::Size | Self::Used | Self::Avail | Self::Itotal | Self::Iused | Self::Iavail => 5,
            Self::File | Self::Target => 0,
        }
    }

    fn header(
        self,
        block_size: u64,
        human_1024: bool,
        human_1000: bool,
        posix: bool,
        has_output: bool,
    ) -> Vec<u8> {
        match self {
            Self::Source => b"Filesystem".to_vec(),
            Self::Fstype => b"Type".to_vec(),
            Self::Itotal => b"Inodes".to_vec(),
            Self::Iused => b"IUsed".to_vec(),
            Self::Iavail => b"IFree".to_vec(),
            Self::Ipcent => b"IUse%".to_vec(),
            Self::Size => {
                if human_1024 || human_1000 {
                    b"Size".to_vec()
                } else if block_size == 1024 && posix {
                    b"1024-blocks".to_vec()
                } else {
                    const IEC: [&str; 6] = ["1K", "1M", "1G", "1T", "1P", "1E"];
                    const SI: [&str; 6] = ["1kB", "1MB", "1GB", "1TB", "1PB", "1EB"];
                    let mut out_hdr = None;
                    let mut p = 1024u64;
                    for tag in IEC {
                        if block_size == p {
                            out_hdr = Some(format!("{tag}-blocks").into_bytes());
                            break;
                        }
                        p = p.saturating_mul(1024);
                    }
                    if out_hdr.is_none() {
                        let mut p10 = 1000u64;
                        for tag in SI {
                            if block_size == p10 {
                                out_hdr = Some(format!("{tag}-blocks").into_bytes());
                                break;
                            }
                            p10 = p10.saturating_mul(1000);
                        }
                    }
                    out_hdr.unwrap_or_else(|| format!("{block_size}-blocks").into_bytes())
                }
            }
            Self::Used => b"Used".to_vec(),
            Self::Avail => {
                if has_output || human_1024 || human_1000 {
                    b"Avail".to_vec()
                } else {
                    b"Available".to_vec()
                }
            }
            Self::Pcent => {
                if posix {
                    b"Capacity".to_vec()
                } else {
                    b"Use%".to_vec()
                }
            }
            Self::File => b"File".to_vec(),
            Self::Target => b"Mounted on".to_vec(),
        }
    }
}

#[derive(Clone)]
struct MountEntry {
    dev_maj_min: Option<(u32, u32)>,
    target: Vec<u8>,
    fstype: Vec<u8>,
    source: Vec<u8>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Show information about the file system on which each FILE resides,\n",
            "or all file systems by default.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --all\n",
            "         include pseudo, duplicate, inaccessible file systems\n",
            "  -B, --block-size=SIZE\n",
            "         scale sizes by SIZE before printing them; see SIZE format below;\n",
            "         E.g., '-BM' prints sizes in units of 1,048,576 bytes\n",
            "  -h, --human-readable\n",
            "         print sizes in powers of 1024 (e.g., 1023M)\n",
            "  -H, --si\n",
            "         print sizes in powers of 1000 (e.g., 1.1G)\n",
            "  -i, --inodes\n",
            "         list inode information instead of block usage\n",
            "  -k\n",
            "         like --block-size=1K\n",
            "  -l, --local\n",
            "         limit listing to local file systems\n",
            "      --no-sync\n",
            "         do not invoke sync before getting usage info (default)\n",
            "      --output[=FIELD_LIST]\n",
            "         use the output format defined by FIELD_LIST,\n",
            "         or print all fields if FIELD_LIST is omitted\n",
            "  -P, --portability\n",
            "         use the POSIX output format\n",
            "      --sync\n",
            "         invoke sync before getting usage info\n",
            "      --total\n",
            "         elide all entries insignificant to available space,\n",
            "         and produce a grand total\n",
            "  -t, --type=TYPE\n",
            "         limit listing to file systems of type TYPE\n",
            "  -T, --print-type\n",
            "         print file system type\n",
            "  -x, --exclude-type=TYPE\n",
            "         limit listing to file systems not of type TYPE\n",
            "  -v\n",
            "         (ignored)\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nDisplay values are in units of the first available SIZE from --block-size,\n",
            "and the DF_BLOCK_SIZE, BLOCK_SIZE and BLOCKSIZE environment variables.\n",
            "Otherwise, units default to 1024 bytes (or 512 if POSIXLY_CORRECT is set).\n\n",
            "The SIZE argument is an integer and optional unit (example: 10K is 10*1024).\n",
            "Units are K,M,G,T,P,E,Z,Y,R,Q (powers of 1024) or KB,MB,... (powers of 1000).\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n\n",
            "FIELD_LIST is a comma-separated list of columns to be included.  Valid\n",
            "field names are: 'source', 'fstype', 'itotal', 'iused', 'iavail', 'ipcent',\n",
            "'size', 'used', 'avail', 'pcent', 'file' and 'target' (see info page).\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "df");
    out
}

fn unescape_mount_field(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 3 < raw.len() && raw[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            let v = ((raw[i + 1] - b'0') << 6) | ((raw[i + 2] - b'0') << 3) | (raw[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn parse_u32_ascii(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0u32;
    for &b in raw {
        v = v.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(v)
}

fn sanitize_df_cell(raw: &[u8], tty_out: bool, locale: LocaleKind) -> Vec<u8> {
    if !tty_out {
        return raw
            .iter()
            .map(|&b| if b <= 0x1f || b == 0x7f { b'?' } else { b })
            .collect();
    }
    if !matches!(locale, LocaleKind::Utf8) {
        return raw
            .iter()
            .map(|&b| if b <= 0x1f || b >= 0x7f { b'?' } else { b })
            .collect();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        match core::str::from_utf8(&raw[i..]) {
            Ok(valid) => {
                for ch in valid.chars() {
                    if ch.is_control() {
                        out.push(b'?');
                    } else {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                }
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if good > 0 {
                    if let Ok(valid) = core::str::from_utf8(&raw[i..i + good]) {
                        for ch in valid.chars() {
                            if ch.is_control() {
                                out.push(b'?');
                            } else {
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                        }
                    }
                    i += good;
                }
                if i < raw.len() {
                    out.push(b'?');
                    i += 1;
                }
            }
        }
    }
    out
}

fn cell_display_width(cell: &[u8], locale: LocaleKind) -> usize {
    display_width(cell, locale).unwrap_or(cell.len())
}

fn canon_dev_path(path: &[u8], sys: &mut dyn Sys) -> Vec<u8> {
    canonicalize_path(path, CanMode::Existing, false, sys)
        .ok()
        .filter(|c| c.starts_with(b"/"))
        .unwrap_or_else(|| path.to_vec())
}

fn read_mounts(sys: &dyn Sys) -> Vec<MountEntry> {
    let mut out = Vec::new();
    if let Ok(data) = sys.read_file(b"/proc/self/mountinfo") {
        for line in data.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
            if fields.len() < 10 {
                continue;
            }
            let Some(dash_pos) = fields.iter().position(|&f| f == b"-") else {
                continue;
            };
            if dash_pos + 2 >= fields.len() {
                continue;
            }
            let dev_maj_min = fields[2]
                .iter()
                .position(|&b| b == b':')
                .and_then(|c| Some((parse_u32_ascii(&fields[2][..c])?, parse_u32_ascii(&fields[2][c + 1..])?)));
            let target = unescape_mount_field(fields[4]);
            let fstype = unescape_mount_field(fields[dash_pos + 1]);
            let source = unescape_mount_field(fields[dash_pos + 2]);
            out.push(MountEntry {
                dev_maj_min,
                target,
                fstype,
                source,
            });
        }
    } else if let Ok(data) = sys.read_file(b"/proc/mounts") {
        for line in data.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
            if fields.len() < 3 {
                continue;
            }
            out.push(MountEntry {
                dev_maj_min: None,
                source: unescape_mount_field(fields[0]),
                target: unescape_mount_field(fields[1]),
                fstype: unescape_mount_field(fields[2]),
            });
        }
    }
    out
}

fn is_pseudo_fs(fstype: &[u8]) -> bool {
    matches!(
        fstype,
        b"proc"
            | b"sysfs"
            | b"devpts"
            | b"tmpfs"
            | b"devtmpfs"
            | b"cgroup"
            | b"cgroup2"
            | b"pstore"
            | b"bpf"
            | b"tracefs"
            | b"debugfs"
            | b"securityfs"
            | b"mqueue"
            | b"hugetlbfs"
            | b"autofs"
            | b"overlay"
            | b"nsfs"
    )
}

fn format_scaled(val: u128, unit: u64, human_1024: bool, human_1000: bool) -> Vec<u8> {
    if !human_1024 && !human_1000 {
        let u = u128::from(unit.max(1));
        return format!("{}", val.div_ceil(u)).into_bytes();
    }
    let base: u128 = if human_1000 { 1000 } else { 1024 };
    let suffixes = if human_1000 {
        b" kMGTPEZYRQ"
    } else {
        b" KMGTPEZYRQ"
    };
    let mut v = val;
    let mut idx = 0usize;
    while v >= base && idx + 1 < suffixes.len() {
        v /= base;
        idx += 1;
    }
    if idx == 0 {
        format!("{val}").into_bytes()
    } else {
        let divisor = base.pow(idx as u32);
        let tenths = (val * 10).div_ceil(divisor);
        if tenths < 100 {
            format!("{}.{}{}", tenths / 10, tenths % 10, char::from(suffixes[idx])).into_bytes()
        } else {
            format!("{}{}", tenths.div_ceil(10), char::from(suffixes[idx])).into_bytes()
        }
    }
}

fn format_pct(used: u128, avail: u128) -> Vec<u8> {
    let total = used + avail;
    if total == 0 {
        return b"-".to_vec();
    }
    let pct = (used * 100).div_ceil(total);
    format!("{pct}%").into_bytes()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posix_env = is_posixly_correct(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        posix_env,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut include_all = false;
    let mut block_size: u64 = if posix_env { 512 } else { 1024 };
    let mut human_1024 = false;
    let mut human_1000 = false;
    let mut inodes_mode = false;
    let mut local_only = false;
    let mut output_cols: Option<Vec<DfCol>> = None;
    let mut posix_mode = false;
    let mut do_sync = false;
    let mut show_total = false;
    let mut print_type = false;
    let mut inc_types: Vec<Vec<u8>> = Vec::new();
    let mut exc_types: Vec<Vec<u8>> = Vec::new();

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
                let text = format_version_authors(
                    "df",
                    &[
                        Author { ascii: "Torbjorn Granlund", utf8: "Torbjörn Granlund" },
                        Author { ascii: "David MacKenzie", utf8: "David MacKenzie" },
                        Author { ascii: "Paul Eggert", utf8: "Paul Eggert" },
                    ],
                    locale,
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => include_all = true,
                x if x == b'B' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_unsigned_with_suffix(raw, b"kKMGTPEZYRQ", false) {
                        Ok(v) if v > 0 && v <= u64::MAX as u128 => {
                            block_size = v as u64;
                            human_1024 = false;
                            human_1000 = false;
                        }
                        Ok(_) | Err(SizeError::Invalid) | Err(SizeError::Overflow) => {
                            let mut msg = Vec::from(&b"invalid --block-size argument "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                x if x == b'h' as i32 => {
                    human_1024 = true;
                    human_1000 = false;
                }
                x if x == b'H' as i32 => {
                    human_1000 = true;
                    human_1024 = false;
                }
                x if x == b'i' as i32 => inodes_mode = true,
                x if x == b'k' as i32 => {
                    block_size = 1024;
                    human_1024 = false;
                    human_1000 = false;
                }
                x if x == b'm' as i32 => {
                    block_size = 1024 * 1024;
                    human_1024 = false;
                    human_1000 = false;
                }
                x if x == b'l' as i32 => local_only = true,
                NO_SYNC_VAL => do_sync = false,
                SYNC_VAL => do_sync = true,
                TOTAL_VAL => show_total = true,
                x if x == b'P' as i32 => posix_mode = true,
                x if x == b'T' as i32 => print_type = true,
                x if x == b't' as i32 => {
                    if let Some(t) = arg {
                        inc_types.push(t.to_vec());
                    }
                }
                x if x == b'x' as i32 => {
                    if let Some(t) = arg {
                        exc_types.push(t.to_vec());
                    }
                }
                OUTPUT_VAL => {
                    let existing = output_cols.take().unwrap_or_default();
                    let mut v = existing;
                    let cols = if let Some(list) = arg {
                        for part in list.split(|&b| b == b',') {
                            let Some(col) = DfCol::from_name(part) else {
                                let mut msg = Vec::from(&b"option --output: field "[..]);
                                msg.extend_from_slice(&quote_locale(part, locale));
                                msg.extend_from_slice(b" unknown");
                                let mut full = format_error(program_name, None, &msg);
                                append_try_help(&mut full, program_name);
                                emit_stderr(sys, &full);
                                return 1;
                            };
                            if v.contains(&col) {
                                let mut msg = Vec::from(&b"option --output: field "[..]);
                                msg.extend_from_slice(&quote_locale(part, locale));
                                msg.extend_from_slice(b" used more than once");
                                let mut full = format_error(program_name, None, &msg);
                                append_try_help(&mut full, program_name);
                                emit_stderr(sys, &full);
                                return 1;
                            }
                            v.push(col);
                        }
                        v
                    } else {
                        for col in [
                            DfCol::Source,
                            DfCol::Fstype,
                            DfCol::Itotal,
                            DfCol::Iused,
                            DfCol::Iavail,
                            DfCol::Ipcent,
                            DfCol::Size,
                            DfCol::Used,
                            DfCol::Avail,
                            DfCol::Pcent,
                            DfCol::File,
                            DfCol::Target,
                        ] {
                            if !v.contains(&col) {
                                v.push(col);
                            }
                        }
                        v
                    };
                    output_cols = Some(cols);
                }
                _ => {}
            },
        }
    }

    if posix_mode && output_cols.is_some() {
        let mut msg = format_error(program_name, None, b"options -P and --output are mutually exclusive");
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }
    if inodes_mode && output_cols.is_some() {
        let mut msg = format_error(program_name, None, b"options -i and --output are mutually exclusive");
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }
    if print_type && output_cols.is_some() {
        let mut msg = format_error(program_name, None, b"options -T and --output are mutually exclusive");
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }
    let has_output = output_cols.is_some();
    if do_sync {
        sys.sync_all();
    }

    let cols: Vec<DfCol> = if let Some(c) = output_cols {
        c
    } else if inodes_mode {
        if print_type {
            alloc::vec![
                DfCol::Source,
                DfCol::Fstype,
                DfCol::Itotal,
                DfCol::Iused,
                DfCol::Iavail,
                DfCol::Ipcent,
                DfCol::Target,
            ]
        } else {
            alloc::vec![
                DfCol::Source,
                DfCol::Itotal,
                DfCol::Iused,
                DfCol::Iavail,
                DfCol::Ipcent,
                DfCol::Target,
            ]
        }
    } else if print_type {
        alloc::vec![
            DfCol::Source,
            DfCol::Fstype,
            DfCol::Size,
            DfCol::Used,
            DfCol::Avail,
            DfCol::Pcent,
            DfCol::Target,
        ]
    } else {
        alloc::vec![
            DfCol::Source,
            DfCol::Size,
            DfCol::Used,
            DfCol::Avail,
            DfCol::Pcent,
            DfCol::Target,
        ]
    };

    let tty_out = sys.is_tty(1);
    let mounts = read_mounts(sys);
    let mut rows: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut ok = true;
    let mut total_blocks = 0u128;
    let mut total_used = 0u128;
    let mut total_avail = 0u128;
    let mut total_itotal = 0u128;
    let mut total_iused = 0u128;
    let mut total_iavail = 0u128;

    let type_selected = |fstype: &[u8]| -> bool {
        if !inc_types.is_empty() && !inc_types.iter().any(|t| t.as_slice() == fstype) {
            return false;
        }
        if exc_types.iter().any(|t| t.as_slice() == fstype) {
            return false;
        }
        true
    };

    let mut add_mount_row = |source: &[u8], fstype: &[u8], target: &[u8], file_arg: &[u8], sfs: rustbox_sys::StatFsInfo| {
        let bunit = if sfs.frsize > 0 { sfs.frsize } else { sfs.bsize.max(1) };
        let btotal = u128::from(sfs.blocks) * u128::from(bunit);
        let bused = u128::from(sfs.blocks.saturating_sub(sfs.bfree)) * u128::from(bunit);
        let bavail = u128::from(sfs.bavail) * u128::from(bunit);
        let itotal = u128::from(sfs.files);
        let iused = u128::from(sfs.files.saturating_sub(sfs.ffree));
        let iavail = u128::from(sfs.ffree);

        total_blocks += btotal;
        total_used += bused;
        total_avail += bavail;
        total_itotal += itotal;
        total_iused += iused;
        total_iavail += iavail;

        let mut row = Vec::with_capacity(cols.len());
        for &c in &cols {
            let cell = match c {
                DfCol::Source => sanitize_df_cell(source, tty_out, locale),
                DfCol::Fstype => sanitize_df_cell(fstype, tty_out, locale),
                DfCol::Itotal => format!("{itotal}").into_bytes(),
                DfCol::Iused => format!("{iused}").into_bytes(),
                DfCol::Iavail => format!("{iavail}").into_bytes(),
                DfCol::Ipcent => format_pct(iused, iavail),
                DfCol::Size => format_scaled(btotal, block_size, human_1024, human_1000),
                DfCol::Used => format_scaled(bused, block_size, human_1024, human_1000),
                DfCol::Avail => format_scaled(bavail, block_size, human_1024, human_1000),
                DfCol::Pcent => format_pct(bused, bavail),
                DfCol::File => sanitize_df_cell(file_arg, tty_out, locale),
                DfCol::Target => sanitize_df_cell(target, tty_out, locale),
            };
            row.push(cell);
        }
        rows.push(row);
    };

    if parsed.operands.is_empty() {
        for m in &mounts {
            if !include_all && is_pseudo_fs(&m.fstype) {
                continue;
            }
            if local_only && (m.source.contains(&b':') || m.fstype.starts_with(b"nfs")) {
                continue;
            }
            if !type_selected(&m.fstype) {
                continue;
            }
            if let Ok(sfs) = sys.statfs_info(&m.target) {
                add_mount_row(&m.source, &m.fstype, &m.target, b"-", sfs);
            }
        }
    } else {
        for &op in &parsed.operands {
            let st = match sys.stat(op, true) {
                Ok(s) => s,
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(op, locale)));
                    ok = false;
                    continue;
                }
            };
            let ftype = st.mode & 0o170000;
            if ftype == 0o060000 || ftype == 0o020000 {
                let canon_op = canon_dev_path(op, sys);
                let mut best_match: Option<&MountEntry> = None;
                let mut best_match_accessible = false;
                let mut best_match_len = usize::MAX;
                let mut eclipsed_device = false;
                for m in &mounts {
                    let m_dev = canon_dev_path(&m.source, sys);
                    if m_dev == canon_op {
                        let last_dev = mounts
                            .iter()
                            .rfind(|x| x.target == m.target)
                            .map(|le| canon_dev_path(&le.source, sys));
                        eclipsed_device = last_dev.as_deref().is_some_and(|ld| ld != m_dev.as_slice());
                        let len = m.target.len();
                        if !eclipsed_device && (!best_match_accessible || len < best_match_len) {
                            let this_acc = sys.stat(&m.target, true).is_ok();
                            if this_acc {
                                best_match_accessible = true;
                            }
                            if this_acc || (!best_match_accessible && len < best_match_len) {
                                best_match = Some(m);
                                if len == 1 {
                                    break;
                                }
                                best_match_len = len;
                            }
                        }
                    }
                }
                if let Some(m) = best_match {
                    if !type_selected(&m.fstype) {
                        continue;
                    }
                    if let Ok(sfs) = sys.statfs_info(&m.target) {
                        add_mount_row(&m.source, &m.fstype, &m.target, op, sfs);
                    }
                    continue;
                } else if eclipsed_device {
                    let mut msg = Vec::from(&b"cannot access "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(op, locale));
                    msg.extend_from_slice(b": over-mounted by another device");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                    continue;
                }
            }
            let maj = linux_major(st.dev);
            let min = linux_minor(st.dev);
            let abs = canonicalize_path(op, CanMode::Existing, false, sys).ok();
            let target_matches_abs = |m: &&MountEntry| -> bool {
                let Some(ref a) = abs else {
                    return false;
                };
                m.target == b"/"
                    || a == &m.target
                    || (a.starts_with(&m.target) && a.get(m.target.len()) == Some(&b'/'))
            };
            let matched = mounts
                .iter()
                .filter(|m| m.dev_maj_min == Some((maj, min)) && target_matches_abs(m))
                .max_by_key(|m| m.target.len())
                .or_else(|| mounts.iter().rfind(|m| m.dev_maj_min == Some((maj, min))))
                .or_else(|| {
                    mounts
                        .iter()
                        .filter(target_matches_abs)
                        .max_by_key(|m| m.target.len())
                });
            if let Some(m) = matched {
                if !type_selected(&m.fstype) {
                    continue;
                }
                if let Ok(sfs) = sys.statfs_info(op) {
                    add_mount_row(&m.source, &m.fstype, &m.target, op, sfs);
                }
            } else {
                if !type_selected(b"-") {
                    continue;
                }
                if let Ok(sfs) = sys.statfs_info(op) {
                    add_mount_row(op, b"-", op, op, sfs);
                }
            }
        }
    }

    if rows.is_empty() {
        if ok {
            emit_stderr(sys, &format_error(program_name, None, b"no file systems processed"));
            return 1;
        }
        return 1;
    }

    if show_total {
        let mut row = Vec::with_capacity(cols.len());
        for (idx, &c) in cols.iter().enumerate() {
            let cell = match c {
                DfCol::Source => b"total".to_vec(),
                DfCol::Fstype | DfCol::File | DfCol::Target => {
                    if idx == 0 {
                        b"total".to_vec()
                    } else {
                        b"-".to_vec()
                    }
                }
                DfCol::Itotal => format!("{total_itotal}").into_bytes(),
                DfCol::Iused => format!("{total_iused}").into_bytes(),
                DfCol::Iavail => format!("{total_iavail}").into_bytes(),
                DfCol::Ipcent => format_pct(total_iused, total_iavail),
                DfCol::Size => format_scaled(total_blocks, block_size, human_1024, human_1000),
                DfCol::Used => format_scaled(total_used, block_size, human_1024, human_1000),
                DfCol::Avail => format_scaled(total_avail, block_size, human_1024, human_1000),
                DfCol::Pcent => format_pct(total_used, total_avail),
            };
            row.push(cell);
        }
        rows.push(row);
    }

    let header: Vec<Vec<u8>> = cols
        .iter()
        .map(|&c| c.header(block_size, human_1024, human_1000, posix_mode, has_output))
        .collect();
    let mut widths: Vec<usize> = header
        .iter()
        .enumerate()
        .map(|(i, h)| cell_display_width(h, locale).max(cols[i].min_width()))
        .collect();
    for r in &rows {
        for (i, cell) in r.iter().enumerate() {
            widths[i] = widths[i].max(cell_display_width(cell, locale));
        }
    }

    let mut out = Vec::new();
    let render_row = |out: &mut Vec<u8>, cells: &[Vec<u8>]| {
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            let last = i + 1 == cells.len();
            let w = cell_display_width(cell, locale);
            if cols[i].is_right_aligned() {
                for _ in w..widths[i] {
                    out.push(b' ');
                }
                out.extend_from_slice(cell);
            } else {
                out.extend_from_slice(cell);
                if !last {
                    for _ in w..widths[i] {
                        out.push(b' ');
                    }
                }
            }
        }
        out.push(b'\n');
    };
    render_row(&mut out, &header);
    for r in &rows {
        render_row(&mut out, r);
    }

    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
        return code;
    }
    i32::from(!ok)
}

#[cfg(test)]
mod tests {
    use super::sanitize_df_cell;
    use rustbox_core::locale::LocaleKind;

    #[test]
    fn sanitize_cell_respects_tty_and_locale() {
        assert_eq!(sanitize_df_cell(b"mount\npoint", false, LocaleKind::Utf8), b"mount?point");
        assert_eq!(
            sanitize_df_cell(b"m\xf3unt p\xf3int", false, LocaleKind::Utf8),
            b"m\xf3unt p\xf3int"
        );
        assert_eq!(
            sanitize_df_cell(b"m\xf3unt\np\xf3int", true, LocaleKind::Utf8),
            b"m?unt?p?int"
        );
        assert_eq!(sanitize_df_cell(b"caf\xc3\xa9", true, LocaleKind::Utf8), b"caf\xc3\xa9");
    }
}
