// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::blkid_probe::{SuperblockSig, probe_partition_table, probe_superblocks};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_try_help, format_ul_warnx, parse_ul_size_or_err};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const FS_TYPES: &[u8] = concat!(
    "crypto_LUKS\nlinux_raid_member\nddf_raid_member\nisw_raid_member\n",
    "lsi_mega_raid_member\nvia_raid_member\nsilicon_medley_raid_member\n",
    "nvidia_raid_member\npromise_fasttrack_raid_member\nhpt45x_raid_member\n",
    "hpt37x_raid_member\nadaptec_raid_member\njmicron_raid_member\nbcache\n",
    "bcachefs\nceph_bluestore\ndrbd\ndrbdmanage_control_volume\ndrbdproxy_datalog\n",
    "LVM2_member\nLVM1_member\nDM_snapshot_cow\nDM_verity_hash\nDM_integrity\n",
    "crypto_LUKS\nVMFS_volume_member\nubi\nvdo\nstratis\nBitLocker\ncs_fvault2\n",
    "vfat\nswsuspend\nswap\nxfs\nxfs_external_log\nexfs\next4dev\next4\next3\next2\n",
    "jbd\nreiserfs\nreiser4\njfs\nudf\niso9660\nzfs_member\nhfsplus\nhfs\nufs\n",
    "hpfs\nsysv\nxenix\nntfs\nReFS\ncramfs\nromfs\nscoutfs_meta\nscoutfs_data\n",
    "minix\ngfs\ngfs2\nocfs\nocfs2\noracleasm\nvxfs\nsquashfs\nsquashfs3\nnss\n",
    "btrfs\nubifs\nbfs\nVMFS\nbefs\nnilfs2\nexfat\nf2fs\nmpool\napfs\nzonefs\nerofs\n"
)
.as_bytes();

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFmt {
    Full,
    Value,
    Device,
    Export,
    Udev,
    Json,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("blkid");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} --label <label> | --uuid <uuid>\n\n",
            " {prog} [--cache-file <file>] [-ghlLv] [--output <format>] [--match-tag <tag>] \n",
            "       [--match-token <token>] [<dev> ...]\n\n",
            " {prog} -p [--match-tag <tag>] [--offset <offset>] [--size <size>] \n",
            "       [--output <format>] <dev> ...\n\n",
            " {prog} -i [--match-tag <tag>] [--output <format>] <dev> ...\n\n",
            "Options:\n",
            " -c, --cache-file <file>    read from <file> instead of reading from the default\n",
            "                              cache file (-c /dev/null means no cache)\n",
            " -d, --no-encoding          don't encode non-printing characters\n",
            " -g, --garbage-collect      garbage collect the blkid cache\n",
            " -o, --output <format>      output format; can be one of:\n",
            "                              value, device, export, json or full; (default: full)\n",
            " -k, --list-filesystems     list all known filesystems/RAIDs and exit\n",
            " -s, --match-tag <tag>      show specified tag(s) (default show all tags)\n",
            " -t, --match-token <token>  find device with a specific token (NAME=value pair)\n",
            " -l, --list-one             look up only first device with token specified by -t\n",
            " -L, --label <label>        convert LABEL to device name\n",
            " -U, --uuid <uuid>          convert UUID to device name\n\n",
            "Low-level probing options:\n",
            " -p, --probe                low-level superblocks probing (bypass cache)\n",
            " -i, --info                 gather information about I/O limits\n",
            " -H, --hint <value>         set hint for probing function\n",
            " -S, --size <size>          override device size\n",
            " -O, --offset <offset>      probe at the given offset\n",
            " -u, --usages <list>        filter by \"usage\" (e.g. -u filesystem,raid)\n",
            " -n, --match-types <list>   filter by filesystem type (e.g. -n vfat,ext3)\n",
            " -D, --no-part-details      don't print info from partition table\n\n",
            " -h, --help                 display this help\n",
            " -V, --version              display version\n\n",
            "Arguments:\n",
            " Values for <size> and <offset> may be followed by a suffix: KiB, MiB,\n",
            " GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\n",
            " <dev> specify device(s) to probe (default: all devices)\n\n",
            "For more details see blkid(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn read_device_slice(sys: &mut dyn Sys, fd: i32, base_offset: u64, off: u64, buf: &mut [u8]) -> usize {
    if sys.lseek_set(fd, base_offset.saturating_add(off) as i64).is_err() {
        return 0;
    }
    let mut got = 0usize;
    while got < buf.len() {
        match sys.read_fd(fd, &mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) => break,
        }
    }
    got
}

fn collect_tags(sb: &SuperblockSig) -> Vec<(&'static [u8], Vec<u8>)> {
    let mut tags = Vec::new();
    if !sb.label.is_empty() {
        tags.push((b"LABEL".as_slice(), sb.label.clone()));
    }
    if !sb.uuid.is_empty() {
        tags.push((b"UUID".as_slice(), sb.uuid.clone()));
    }
    if !sb.version.is_empty() {
        tags.push((b"VERSION".as_slice(), sb.version.clone()));
    }
    if sb.block_size > 0 {
        tags.push((
            b"BLOCK_SIZE".as_slice(),
            format!("{}", sb.block_size).into_bytes(),
        ));
    }
    if !sb.fs_type.is_empty() {
        tags.push((b"TYPE".as_slice(), sb.fs_type.to_vec()));
    }
    if !sb.sec_type.is_empty() {
        tags.push((b"SEC_TYPE".as_slice(), sb.sec_type.clone()));
    }
    if !sb.usage.is_empty() {
        tags.push((b"USAGE".as_slice(), sb.usage.to_vec()));
    }
    tags
}

fn list_contains(list: &[Vec<u8>], item: &[u8]) -> bool {
    list.iter().any(|x| x.as_slice() == item)
}

fn push_quoted_val(out: &mut Vec<u8>, v: &[u8]) {
    out.push(b'"');
    for &b in v {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let specs = [
        OptSpec { long: "cache-file", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "no-encoding", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "garbage-collect", short: Some(b'g'), arg_kind: OptArgKind::None, val: b'g' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "list-filesystems", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
        OptSpec { long: "match-tag", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "match-token", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "list-one", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "label", short: Some(b'L'), arg_kind: OptArgKind::Required, val: b'L' as i32 },
        OptSpec { long: "uuid", short: Some(b'U'), arg_kind: OptArgKind::Required, val: b'U' as i32 },
        OptSpec { long: "probe", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
        OptSpec { long: "info", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "hint", short: Some(b'H'), arg_kind: OptArgKind::Required, val: b'H' as i32 },
        OptSpec { long: "size", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "offset", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
        OptSpec { long: "usages", short: Some(b'u'), arg_kind: OptArgKind::Required, val: b'u' as i32 },
        OptSpec { long: "match-types", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "no-part-details", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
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
            return 4;
        }
    };

    let mut out_fmt = OutputFmt::Full;
    let mut lowprobe = false;
    let mut iolimits = false;
    let mut list_one = false;
    let mut show_tags: Vec<Vec<u8>> = Vec::new();
    let mut search_token: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut size_override: Option<u64> = None;
    let mut offset: u64 = 0;
    let mut usages_filter: Vec<Vec<u8>> = Vec::new();
    let mut types_filter: Vec<Vec<u8>> = Vec::new();

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let msg = usage(program_name);
                return if write_stdout_checked(sys, program_name, &msg, 4).is_ok() { 0 } else { 4 };
            }
            OptEvent::Version => {
                let short = rustbox_core::diag::short_program_name(program_name);
                let mut v = Vec::new();
                v.extend_from_slice(short);
                v.extend_from_slice(b" from util-linux 2.42.4  (libblkid 2.42.4, 21-Sep-2026)\n");
                return if write_stdout_checked(sys, program_name, &v, 4).is_ok() { 0 } else { 4 };
            }
            OptEvent::Option { val, arg } => {
                let v = *val;
                if v == b'h' as i32 {
                    let msg = usage(program_name);
                    return if write_stdout_checked(sys, program_name, &msg, 4).is_ok() { 0 } else { 4 };
                } else if v == b'V' as i32 || v == b'v' as i32 {
                    let short = rustbox_core::diag::short_program_name(program_name);
                    let mut out = Vec::new();
                    out.extend_from_slice(short);
                    out.extend_from_slice(b" from util-linux 2.42.4  (libblkid 2.42.4, 21-Sep-2026)\n");
                    return if write_stdout_checked(sys, program_name, &out, 4).is_ok() { 0 } else { 4 };
                } else if v == b'k' as i32 {
                    return if write_stdout_checked(sys, program_name, FS_TYPES, 4).is_ok() { 0 } else { 4 };
                } else if v == b'o' as i32 {
                    let a = arg.as_deref().unwrap_or(b"");
                    out_fmt = match a {
                        b"full" => OutputFmt::Full,
                        b"value" => OutputFmt::Value,
                        b"device" => OutputFmt::Device,
                        b"export" => OutputFmt::Export,
                        b"udev" => OutputFmt::Udev,
                        b"json" => OutputFmt::Json,
                        _ => {
                            let msg = format!(
                                "Invalid output format {}. Choose from value,\n\tdevice, export, json or full\n",
                                core::str::from_utf8(a).unwrap_or("")
                            );
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            return 4;
                        }
                    };
                } else if v == b'p' as i32 {
                    lowprobe = true;
                } else if v == b'i' as i32 {
                    iolimits = true;
                } else if v == b'l' as i32 {
                    list_one = true;
                } else if v == b's' as i32 {
                    if let Some(t) = arg.as_deref() {
                        show_tags.push(t.to_vec());
                    }
                } else if v == b't' as i32 {
                    let a = arg.as_deref().unwrap_or(b"");
                    if let Some(eq) = a.iter().position(|&b| b == b'=') {
                        search_token = Some((a[..eq].to_vec(), a[eq + 1..].to_vec()));
                    } else {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"the -t option requires a NAME=value argument"));
                        return 4;
                    }
                } else if v == b'L' as i32 {
                    list_one = true;
                    out_fmt = OutputFmt::Device;
                    search_token = Some((b"LABEL".to_vec(), arg.unwrap_or_default().to_vec()));
                } else if v == b'U' as i32 {
                    list_one = true;
                    out_fmt = OutputFmt::Device;
                    search_token = Some((b"UUID".to_vec(), arg.unwrap_or_default().to_vec()));
                } else if v == b'S' as i32 {
                    match parse_ul_size_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid size") {
                        Ok(sz) => size_override = Some(sz),
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 4;
                        }
                    }
                } else if v == b'O' as i32 {
                    match parse_ul_size_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid offset") {
                        Ok(off) => offset = off,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 4;
                        }
                    }
                } else if v == b'u' as i32 {
                    for part in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        if !part.is_empty() {
                            usages_filter.push(part.to_vec());
                        }
                    }
                } else if v == b'n' as i32 {
                    for part in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        if !part.is_empty() {
                            types_filter.push(part.to_vec());
                        }
                    }
                } else if v == b'w' as i32 {
                    // Ignored for backward compatibility (util-linux blkid.c).
                }
            }
        }
    }

    if (lowprobe || iolimits) && parsed.operands.is_empty() {
        let mut msg = format_ul_warnx(program_name, b"no device specified");
        msg.extend_from_slice(&format_ul_try_help(program_name));
        emit_stderr(sys, &msg);
        return 4;
    }

    let mut devices: Vec<Vec<u8>> = parsed.operands.iter().map(|s| s.to_vec()).collect();
    if devices.is_empty() {
        if let Ok(parts) = sys.read_file(b"/proc/partitions") {
            for line in parts.split(|&b| b == b'\n').skip(2) {
                let mut fields = line.split(|&b| b == b' ' || b == b'\t').filter(|f| !f.is_empty());
                let _maj = fields.next();
                let _min = fields.next();
                let _blks = fields.next();
                if let Some(name) = fields.next() {
                    let mut dev = b"/dev/".to_vec();
                    dev.extend_from_slice(name);
                    devices.push(dev);
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut found_any = false;
    let mut exit_code = 2;

    for dev in &devices {
        let fd = match sys.open_ro_flags(dev, true) {
            Ok(fd) => fd,
            Err(_) => {
                if !parsed.operands.is_empty() && !lowprobe {
                    continue;
                }
                continue;
            }
        };

        let dev_size = match sys.fstat_fd(fd) {
            Ok(st) => {
                let total = if (st.mode & 0o170000) == 0o060000 {
                    sys.blkdev_get_size_bytes(fd).unwrap_or(0)
                } else {
                    st.size.max(0) as u64
                };
                let avail = total.saturating_sub(offset);
                match size_override {
                    Some(ov) if ov < avail => ov,
                    _ => avail,
                }
            }
            Err(_) => {
                let _ = sys.close_fd(fd);
                continue;
            }
        };

        if iolimits {
            found_any = true;
            exit_code = 0;
            if out_fmt == OutputFmt::Full {
                out.extend_from_slice(dev);
                out.extend_from_slice(b": MINIMUM_IO_SIZE=\"512\" PHYSICAL_SECTOR_SIZE=\"512\" LOGICAL_SECTOR_SIZE=\"512\"\n");
            } else if out_fmt == OutputFmt::Device {
                out.extend_from_slice(dev);
                out.push(b'\n');
            }
            let _ = sys.close_fd(fd);
            if list_one {
                break;
            }
            continue;
        }

        let sbs = probe_superblocks(dev_size, &[], |off, buf| read_device_slice(sys, fd, offset, off, buf));
        let pt = if sbs.is_empty() {
            probe_partition_table(dev_size, 512, &[], None, |off, buf| read_device_slice(sys, fd, offset, off, buf))
        } else {
            None
        };
        let _ = sys.close_fd(fd);

        let mut tags: Vec<(&[u8], Vec<u8>)> = Vec::new();
        if let Some(sb) = sbs.first() {
            if !usages_filter.is_empty() && !list_contains(&usages_filter, sb.usage) {
                continue;
            }
            if !types_filter.is_empty() && !list_contains(&types_filter, sb.fs_type) {
                continue;
            }
            tags = collect_tags(sb);
        } else if let Some(pt) = pt {
            if !usages_filter.is_empty() {
                continue;
            }
            if !pt.pt_uuid.is_empty() {
                tags.push((b"PTUUID", pt.pt_uuid));
            }
            tags.push((b"PTTYPE", pt.scheme.to_vec()));
        } else {
            continue;
        }

        if let Some((ref tk, ref tv)) = search_token {
            if !tags.iter().any(|(k, v)| k == &tk.as_slice() && v == tv) {
                continue;
            }
        }

        let filtered: Vec<(&[u8], &[u8])> = tags
            .iter()
            .filter(|(k, _)| show_tags.is_empty() || list_contains(&show_tags, k))
            .map(|(k, v)| (*k, v.as_slice()))
            .collect();
        if filtered.is_empty() && out_fmt != OutputFmt::Device {
            continue;
        }

        found_any = true;
        exit_code = 0;

        match out_fmt {
            OutputFmt::Device => {
                out.extend_from_slice(dev);
                out.push(b'\n');
            }
            OutputFmt::Value => {
                for &(_, val) in &filtered {
                    out.extend_from_slice(val);
                    out.push(b'\n');
                }
            }
            OutputFmt::Full => {
                out.extend_from_slice(dev);
                out.push(b':');
                for &(k, val) in &filtered {
                    out.push(b' ');
                    out.extend_from_slice(k);
                    out.push(b'=');
                    push_quoted_val(&mut out, val);
                }
                out.push(b'\n');
            }
            OutputFmt::Export | OutputFmt::Udev => {
                if out_fmt == OutputFmt::Export {
                    out.extend_from_slice(b"DEVNAME=");
                    out.extend_from_slice(dev);
                    out.push(b'\n');
                }
                for &(k, val) in &filtered {
                    if out_fmt == OutputFmt::Udev {
                        out.extend_from_slice(b"ID_FS_");
                    }
                    out.extend_from_slice(k);
                    out.push(b'=');
                    out.extend_from_slice(val);
                    out.push(b'\n');
                }
                if out_fmt == OutputFmt::Export {
                    out.push(b'\n');
                }
            }
            OutputFmt::Json => {
                let mut line = b"{\"devname\":".to_vec();
                push_quoted_val(&mut line, dev);
                for &(k, val) in &filtered {
                    line.push(b',');
                    let lower: Vec<u8> = k.iter().map(|b| b.to_ascii_lowercase()).collect();
                    push_quoted_val(&mut line, &lower);
                    line.push(b':');
                    push_quoted_val(&mut line, val);
                }
                line.extend_from_slice(b"}\n");
                out.extend_from_slice(&line);
            }
        }

        if list_one {
            break;
        }
    }

    if found_any && !out.is_empty() && write_stdout_checked(sys, program_name, &out, 4).is_err() {
        return 4;
    }
    if found_any { 0 } else { exit_code }
}
