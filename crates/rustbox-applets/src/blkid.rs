// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::blkid_probe::{
    SuperblockSig, probe_partition_table, probe_superblocks_with_opts,
};
use rustbox_core::blkid_superblocks::{
    blkid_encode_string, blkid_safe_print, blkid_safe_string,
};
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

const DEFAULT_CACHE_FILE: &[u8] = b"/run/blkid/blkid.tab";
const BLKID_PROBE_MIN_SEC: i64 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFmt {
    Full,
    Value,
    Device,
    Export,
    Udev,
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CacheEntry {
    devname: Vec<u8>,
    devno: u64,
    time_sec: i64,
    time_usec: i64,
    pri: i32,
    tags: Vec<(Vec<u8>, Vec<u8>)>,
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

fn collect_tags(sb: &SuperblockSig, cache_only: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
    if !sb.tags.is_empty() {
        return sb
            .tags
            .iter()
            .filter(|(_, _, cacheable)| !cache_only || *cacheable)
            .map(|(k, v, _)| (k.to_vec(), v.clone()))
            .collect();
    }
    let mut tags = Vec::new();
    if !sb.label.is_empty() {
        tags.push((b"LABEL".to_vec(), sb.label.clone()));
    }
    if !sb.uuid.is_empty() {
        tags.push((b"UUID".to_vec(), sb.uuid.clone()));
    }
    if !cache_only && !sb.version.is_empty() {
        tags.push((b"VERSION".to_vec(), sb.version.clone()));
    }
    if sb.block_size > 0 {
        tags.push((
            b"BLOCK_SIZE".to_vec(),
            format!("{}", sb.block_size).into_bytes(),
        ));
    }
    if !sb.fs_type.is_empty() {
        tags.push((b"TYPE".to_vec(), sb.fs_type.to_vec()));
    }
    if !sb.sec_type.is_empty() {
        tags.push((b"SEC_TYPE".to_vec(), sb.sec_type.clone()));
    }
    if !cache_only && !sb.usage.is_empty() {
        tags.push((b"USAGE".to_vec(), sb.usage.to_vec()));
    }
    tags
}

fn list_contains(list: &[Vec<u8>], item: &[u8]) -> bool {
    list.iter().any(|x| x.as_slice() == item)
}

fn push_json_str(out: &mut Vec<u8>, s: &[u8], lowercase: bool) {
    out.push(b'"');
    for &b in s {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x09 => out.extend_from_slice(b"\\t"),
            0x0a => out.extend_from_slice(b"\\n"),
            0x0c => out.extend_from_slice(b"\\f"),
            0x0d => out.extend_from_slice(b"\\r"),
            0x00..=0x1f => out.extend_from_slice(format!("\\u00{b:02x}").as_bytes()),
            0x20..=0x7f => {
                out.push(if lowercase { b.to_ascii_lowercase() } else { b });
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn append_udev_tag(out: &mut Vec<u8>, name: &[u8], val: &[u8]) {
    if matches!(
        name,
        b"TYPE"
            | b"VERSION"
            | b"SYSTEM_ID"
            | b"PUBLISHER_ID"
            | b"APPLICATION_ID"
            | b"BOOT_SYSTEM_ID"
            | b"VOLUME_ID"
            | b"LOGICAL_VOLUME_ID"
            | b"VOLUME_SET_ID"
            | b"DATA_PREPARER_ID"
    ) {
        out.extend_from_slice(b"ID_FS_");
        out.extend_from_slice(name);
        out.push(b'=');
        out.extend_from_slice(&blkid_encode_string(val));
        out.push(b'\n');
    } else if name == b"UUID" || name.starts_with(b"LABEL") || name == b"UUID_SUB" {
        out.extend_from_slice(b"ID_FS_");
        out.extend_from_slice(name);
        out.push(b'=');
        out.extend_from_slice(&blkid_safe_string(val));
        out.push(b'\n');

        out.extend_from_slice(b"ID_FS_");
        out.extend_from_slice(name);
        out.extend_from_slice(b"_ENC=");
        out.extend_from_slice(&blkid_encode_string(val));
        out.push(b'\n');
    } else if name == b"PTUUID" {
        out.extend_from_slice(b"ID_PART_TABLE_UUID=");
        out.extend_from_slice(val);
        out.push(b'\n');
    } else if name == b"PTTYPE" {
        out.extend_from_slice(b"ID_PART_TABLE_TYPE=");
        out.extend_from_slice(val);
        out.push(b'\n');
    } else if name == b"PART_ENTRY_NAME" || name == b"PART_ENTRY_TYPE" {
        out.extend_from_slice(b"ID_");
        out.extend_from_slice(name);
        out.push(b'=');
        out.extend_from_slice(&blkid_encode_string(val));
        out.push(b'\n');
    } else if name.starts_with(b"PART_ENTRY_") {
        out.extend_from_slice(b"ID_");
        out.extend_from_slice(name);
        out.push(b'=');
        out.extend_from_slice(val);
        out.push(b'\n');
    } else if name.len() >= 15
        && (name.ends_with(b"_SECTOR_SIZE")
            || name.ends_with(b"_IO_SIZE")
            || name == b"ALIGNMENT_OFFSET")
    {
        out.extend_from_slice(b"ID_IOLIMIT_");
        out.extend_from_slice(name);
        out.push(b'=');
        out.extend_from_slice(val);
        out.push(b'\n');
    } else {
        out.extend_from_slice(b"ID_FS_");
        out.extend_from_slice(name);
        out.push(b'=');
        out.extend_from_slice(val);
        out.push(b'\n');
    }
}

fn format_output(
    items: &[(Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>)],
    out_fmt: OutputFmt,
    raw_chars: bool,
    eval: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    if out_fmt == OutputFmt::Json && !eval {
        out.extend_from_slice(b"{\n   \"blkid\": [\n");
        if items.is_empty() {
            out.extend_from_slice(b"\n   ]\n}\n");
            return out;
        }
    }

    for (idx, (dev, filtered)) in items.iter().enumerate() {
        match out_fmt {
            OutputFmt::Device => {
                out.extend_from_slice(dev);
                out.push(b'\n');
            }
            OutputFmt::Value => {
                for (_, val) in filtered {
                    out.extend_from_slice(val);
                    out.push(b'\n');
                }
            }
            OutputFmt::Full => {
                out.extend_from_slice(dev);
                out.push(b':');
                for (k, val) in filtered {
                    out.push(b' ');
                    out.extend_from_slice(k);
                    out.extend_from_slice(b"=\"");
                    out.extend_from_slice(&blkid_safe_print(val, raw_chars, b"\"\\"));
                    out.push(b'"');
                }
                out.push(b'\n');
            }
            OutputFmt::Export => {
                if idx > 0 {
                    out.push(b'\n');
                }
                out.extend_from_slice(b"DEVNAME=");
                out.extend_from_slice(dev);
                out.push(b'\n');
                for (k, val) in filtered {
                    out.extend_from_slice(k);
                    out.push(b'=');
                    out.extend_from_slice(&blkid_safe_print(val, raw_chars, b" \\\"'$`<>"));
                    out.push(b'\n');
                }
            }
            OutputFmt::Udev => {
                for (k, val) in filtered {
                    append_udev_tag(&mut out, k, val);
                }
            }
            OutputFmt::Json => {
                if idx > 0 {
                    out.extend_from_slice(b",\n");
                }
                out.extend_from_slice(b"      {\n         \"device\": ");
                push_json_str(&mut out, dev, false);
                for (k, val) in filtered {
                    out.extend_from_slice(b",\n         ");
                    push_json_str(&mut out, k, true);
                    out.extend_from_slice(b": ");
                    push_json_str(&mut out, val, false);
                }
                out.extend_from_slice(b"\n      }");
            }
        }
    }

    if out_fmt == OutputFmt::Json && !eval {
        out.extend_from_slice(b"\n   ]\n}\n");
    }
    out
}

fn parse_u64_auto(s: &[u8]) -> Option<u64> {
    let st = core::str::from_utf8(s).ok()?.trim();
    if let Some(hex) = st.strip_prefix("0x").or_else(|| st.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if st.len() > 1 && st.starts_with('0') {
        u64::from_str_radix(&st[1..], 8).ok()
    } else {
        st.parse::<u64>().ok()
    }
}

fn parse_cache_xml(data: &[u8]) -> Vec<CacheEntry> {
    let mut entries = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        while i < data.len() && data[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        if !data[i..].starts_with(b"<device") {
            while i < data.len() && data[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        i += 7;
        let mut entry = CacheEntry {
            devname: Vec::new(),
            devno: 0,
            time_sec: 0,
            time_usec: 0,
            pri: 0,
            tags: Vec::new(),
        };
        let mut bad = false;
        loop {
            while i < data.len() && data[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= data.len() {
                bad = true;
                break;
            }
            if data[i] == b'>' {
                i += 1;
                break;
            }
            let kstart = i;
            while i < data.len() && data[i] != b'=' && data[i] != b'>' {
                i += 1;
            }
            if i >= data.len() || data[i] != b'=' {
                bad = true;
                break;
            }
            let key = data[kstart..i].trim_ascii().to_vec();
            i += 1;
            while i < data.len() && data[i].is_ascii_whitespace() {
                i += 1;
            }
            let mut val = Vec::new();
            if i < data.len() && data[i] == b'"' {
                i += 1;
                while i < data.len() {
                    let b = data[i];
                    if b == b'\\' && i + 1 < data.len() {
                        val.push(data[i + 1]);
                        i += 2;
                    } else if b == b'"' {
                        i += 1;
                        break;
                    } else {
                        val.push(b);
                        i += 1;
                    }
                }
            } else {
                while i < data.len() && !data[i].is_ascii_whitespace() && data[i] != b'>' && data[i] != b'<' {
                    val.push(data[i]);
                    i += 1;
                }
            }
            if key == b"DEVNO" {
                if let Some(d) = parse_u64_auto(&val) {
                    entry.devno = d;
                }
            } else if key == b"TIME" {
                if let Some(dot) = val.iter().position(|&b| b == b'.') {
                    entry.time_sec = parse_u64_auto(&val[..dot]).unwrap_or(0) as i64;
                    entry.time_usec = parse_u64_auto(&val[dot + 1..]).unwrap_or(0) as i64;
                } else {
                    entry.time_sec = parse_u64_auto(&val).unwrap_or(0) as i64;
                }
            } else if key == b"PRI" {
                if let Ok(st) = core::str::from_utf8(&val) {
                    if let Ok(p) = st.parse::<i32>() {
                        entry.pri = p;
                    }
                }
            } else if !key.is_empty() {
                if let Some(pos) = entry.tags.iter().position(|(k, _)| k == &key) {
                    entry.tags[pos].1 = val;
                } else {
                    entry.tags.push((key, val));
                }
            }
        }
        if bad {
            break;
        }
        while i < data.len() && data[i].is_ascii_whitespace() {
            i += 1;
        }
        let dstart = i;
        while i < data.len() && data[i] != b'<' && !data[i].is_ascii_whitespace() {
            i += 1;
        }
        entry.devname = data[dstart..i].to_vec();
        while i < data.len() && data[i] != b'\n' {
            i += 1;
        }
        if !entry.devname.is_empty() && entry.tags.iter().any(|(k, _)| k == b"TYPE") {
            entries.push(entry);
        }
    }
    entries
}

fn push_cache_quoted(out: &mut Vec<u8>, val: &[u8]) {
    out.push(b'"');
    for &b in val {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
}

fn format_cache_xml(entries: &[CacheEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        if e.devname.first() != Some(&b'/') || !e.tags.iter().any(|(k, _)| k == b"TYPE") {
            continue;
        }
        out.extend_from_slice(
            format!(
                "<device DEVNO=\"0x{:04x}\" TIME=\"{}.{}\"",
                e.devno, e.time_sec, e.time_usec
            )
            .as_bytes(),
        );
        if e.pri != 0 {
            out.extend_from_slice(format!(" PRI=\"{}\"", e.pri).as_bytes());
        }
        for (k, v) in &e.tags {
            out.push(b' ');
            out.extend_from_slice(k);
            out.push(b'=');
            push_cache_quoted(&mut out, v);
        }
        out.push(b'>');
        out.extend_from_slice(&e.devname);
        out.extend_from_slice(b"</device>\n");
    }
    out
}

fn flush_cache_file(sys: &mut dyn Sys, path: &[u8], entries: &[CacheEntry]) {
    if path == b"/dev/null" {
        return;
    }
    let data = format_cache_xml(entries);
    if data.is_empty() {
        return;
    }
    if path.starts_with(b"/run/blkid/") {
        let _ = sys.mkdir(b"/run/blkid", 0o755);
    }
    if let Ok(fd) = sys.open_truncate_target(path, false) {
        let _ = sys.write_fd(fd, &data);
        let _ = sys.close_fd(fd);
    }
}

fn parse_filter_list(
    raw: &[u8],
    existing: &mut Vec<Vec<u8>>,
    notin_flag: &mut bool,
    is_usage: bool,
    program_name: &[u8],
) -> Result<(), Vec<u8>> {
    let mut s = raw;
    if let Some(rest) = s.strip_prefix(b"no") {
        *notin_flag = true;
        s = rest;
    }
    if s.is_empty() {
        return Err(format_ul_warnx(
            program_name,
            format!("invalid argument: {}", core::str::from_utf8(raw).unwrap_or("")).as_bytes(),
        ));
    }
    for part in s.split(|&b| b == b',') {
        if part.is_empty() {
            continue;
        }
        if is_usage && !matches!(part, b"filesystem" | b"raid" | b"crypto" | b"other") {
            return Err(format_ul_warnx(
                program_name,
                format!(
                    "unknown keyword in -u <list> argument: '{}'",
                    core::str::from_utf8(part).unwrap_or("")
                )
                .as_bytes(),
            ));
        }
        existing.push(part.to_vec());
    }
    Ok(())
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

    let mut out_fmt_opt: Option<OutputFmt> = None;
    let mut cache_file_opt: Option<Vec<u8>> = None;
    let mut raw_chars = false;
    let mut gc_only = false;
    let mut lowprobe_sb = false;
    let mut iolimits = false;
    let mut eval = false;
    let mut list_one = false;
    let mut _no_part_details = false;
    let mut session_offset: u64 = 0;
    let mut show_tags: Vec<Vec<u8>> = Vec::new();
    let mut search_token: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut size_override: Option<u64> = None;
    let mut offset: u64 = 0;
    let mut usages_filter: Vec<Vec<u8>> = Vec::new();
    let mut usages_notin = false;
    let mut types_filter: Vec<Vec<u8>> = Vec::new();
    let mut types_notin = false;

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
                } else if v == b'c' as i32 {
                    if let Some(p) = arg.as_deref() {
                        cache_file_opt = Some(p.to_vec());
                    }
                } else if v == b'd' as i32 {
                    raw_chars = true;
                } else if v == b'g' as i32 {
                    gc_only = true;
                } else if v == b'D' as i32 {
                    _no_part_details = true;
                } else if v == b'o' as i32 {
                    let a = arg.as_deref().unwrap_or(b"");
                    out_fmt_opt = Some(match a {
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
                    });
                } else if v == b'p' as i32 {
                    lowprobe_sb = true;
                } else if v == b'i' as i32 {
                    iolimits = true;
                } else if v == b'H' as i32 {
                    let h = arg.as_deref().unwrap_or(b"");
                    let parsed_h = h.iter().position(|&b| b == b'=').and_then(|eq| {
                        let k = &h[..eq];
                        let val_s = &h[eq + 1..];
                        if k == b"session_offset" {
                            parse_ul_size_or_err(program_name, val_s, b"invalid hint").ok()
                        } else {
                            None
                        }
                    });
                    match parsed_h {
                        Some(off) => session_offset = off,
                        None => {
                            let msg = format!(
                                "Failed to use probing hint: {}",
                                core::str::from_utf8(h).unwrap_or("")
                            );
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            return 4;
                        }
                    }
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
                    eval = true;
                    out_fmt_opt = Some(OutputFmt::Device);
                    search_token = Some((b"LABEL".to_vec(), arg.unwrap_or_default().to_vec()));
                } else if v == b'U' as i32 {
                    list_one = true;
                    eval = true;
                    out_fmt_opt = Some(OutputFmt::Device);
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
                    if let Err(m) = parse_filter_list(
                        arg.as_deref().unwrap_or(b""),
                        &mut usages_filter,
                        &mut usages_notin,
                        true,
                        program_name,
                    ) {
                        emit_stderr(sys, &m);
                        return 4;
                    }
                } else if v == b'n' as i32 {
                    if let Err(m) = parse_filter_list(
                        arg.as_deref().unwrap_or(b""),
                        &mut types_filter,
                        &mut types_notin,
                        false,
                        program_name,
                    ) {
                        emit_stderr(sys, &m);
                        return 4;
                    }
                } else if v == b'w' as i32 {
                    // Ignored for backward compatibility (util-linux blkid.c).
                }
            }
        }
    }

    let lowprobe = lowprobe_sb || iolimits;
    let out_fmt = match out_fmt_opt {
        Some(f) => f,
        None if iolimits && !lowprobe_sb => OutputFmt::Export,
        None => OutputFmt::Full,
    };

    if lowprobe && parsed.operands.is_empty() {
        let mut msg = format_ul_warnx(program_name, b"no device specified");
        msg.extend_from_slice(&format_ul_try_help(program_name));
        emit_stderr(sys, &msg);
        return 4;
    }

    let cache_path = cache_file_opt
        .or_else(|| sys.env_var(b"BLKID_FILE"))
        .unwrap_or_else(|| DEFAULT_CACHE_FILE.to_vec());

    let mut cache_entries: Vec<CacheEntry> = if !lowprobe && !eval && cache_path != b"/dev/null" {
        sys.read_file(&cache_path)
            .map(|d| parse_cache_xml(&d))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut cache_changed = false;

    if gc_only && !lowprobe {
        let orig_len = cache_entries.len();
        cache_entries.retain(|e| {
            let Ok(st) = sys.stat(&e.devname, true) else {
                return false;
            };
            if (st.mode & 0o170000) == 0o060000 {
                if let Ok(fd) = sys.open_ro_flags(&e.devname, true) {
                    let bsz = sys.blkdev_get_size_bytes(fd).unwrap_or(0);
                    let _ = sys.close_fd(fd);
                    if bsz == 0 {
                        return false;
                    }
                }
            }
            true
        });
        if cache_entries.len() != orig_len {
            flush_cache_file(sys, &cache_path, &cache_entries);
        }
        return 0;
    }

    let mut devices: Vec<Vec<u8>> = parsed.operands.iter().map(|s| s.to_vec()).collect();
    if devices.is_empty() {
        for e in &cache_entries {
            if !list_contains(&devices, &e.devname) {
                devices.push(e.devname.clone());
            }
        }
        if let Ok(parts) = sys.read_file(b"/proc/partitions") {
            for line in parts.split(|&b| b == b'\n').skip(2) {
                let mut fields = line.split(|&b| b == b' ' || b == b'\t').filter(|f| !f.is_empty());
                let _maj = fields.next();
                let _min = fields.next();
                let _blks = fields.next();
                if let Some(name) = fields.next() {
                    let mut dev = b"/dev/".to_vec();
                    dev.extend_from_slice(name);
                    if !list_contains(&devices, &dev) {
                        devices.push(dev);
                    }
                }
            }
        }
    }

    let mut matched_items: Vec<(Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>)> = Vec::new();
    let mut exit_code = 2;
    let usages_pair = (usages_notin, usages_filter.clone());
    let types_pair = (types_notin, types_filter.clone());

    for dev in &devices {
        let mut tags: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        if !lowprobe {
            let st_res = sys.stat(dev, true);
            let now = sys.clock_realtime_timespec().unwrap_or((0, 0));
            let cache_idx = cache_entries.iter().position(|e| &e.devname == dev);

            if let Ok(ref st) = st_res {
                if let Some(ci) = cache_idx {
                    let ce = &cache_entries[ci];
                    let diff = now.0.saturating_sub(ce.time_sec);
                    let fresh = now.0 >= ce.time_sec
                        && (st.mtime_sec < ce.time_sec
                            || (st.mtime_sec == ce.time_sec && (st.mtime_nsec / 1000) <= ce.time_usec))
                        && diff < BLKID_PROBE_MIN_SEC;
                    if fresh {
                        tags = ce.tags.clone();
                    }
                }
            }

            if tags.is_empty() {
                let Ok(st) = st_res else {
                    if let Some(ci) = cache_idx {
                        if !parsed.operands.is_empty() {
                            tags = cache_entries[ci].tags.clone();
                        }
                    }
                    if tags.is_empty() {
                        continue;
                    }
                    if let Some((ref tk, ref tv)) = search_token {
                        if !tags.iter().any(|(k, v)| k == tk && v == tv) {
                            continue;
                        }
                    }
                    let filtered: Vec<(Vec<u8>, Vec<u8>)> = tags
                        .into_iter()
                        .filter(|(k, _)| show_tags.is_empty() || list_contains(&show_tags, k))
                        .collect();
                    if filtered.is_empty() && out_fmt != OutputFmt::Device {
                        continue;
                    }
                    exit_code = 0;
                    matched_items.push((dev.clone(), filtered));
                    if list_one {
                        break;
                    }
                    continue;
                };

                let fd = match sys.open_ro_flags(dev, true) {
                    Ok(fd) => fd,
                    Err(_) => {
                        if let Some(ci) = cache_idx {
                            tags = cache_entries[ci].tags.clone();
                        }
                        if tags.is_empty() {
                            continue;
                        }
                        if let Some((ref tk, ref tv)) = search_token {
                            if !tags.iter().any(|(k, v)| k == tk && v == tv) {
                                continue;
                            }
                        }
                        let filtered: Vec<(Vec<u8>, Vec<u8>)> = tags
                            .into_iter()
                            .filter(|(k, _)| show_tags.is_empty() || list_contains(&show_tags, k))
                            .collect();
                        if filtered.is_empty() && out_fmt != OutputFmt::Device {
                            continue;
                        }
                        exit_code = 0;
                        matched_items.push((dev.clone(), filtered));
                        if list_one {
                            break;
                        }
                        continue;
                    }
                };

                let total = if (st.mode & 0o170000) == 0o060000 {
                    sys.blkdev_get_size_bytes(fd).unwrap_or(0)
                } else {
                    st.size.max(0) as u64
                };
                let avail = total.saturating_sub(offset);
                let dev_size = match size_override {
                    Some(ov) if ov < avail => ov,
                    _ => avail,
                };

                let sbs = probe_superblocks_with_opts(
                    dev_size,
                    &[],
                    0,
                    true,
                    &(false, Vec::new()),
                    &(false, Vec::new()),
                    |off, buf| read_device_slice(sys, fd, offset, off, buf),
                );
                let pt = if sbs.is_empty() {
                    probe_partition_table(dev_size, 512, &[], None, |off, buf| {
                        read_device_slice(sys, fd, offset, off, buf)
                    })
                } else {
                    None
                };
                let _ = sys.close_fd(fd);

                if sbs.len() == 1 {
                    tags = collect_tags(&sbs[0], true);
                } else if sbs.is_empty() {
                    if let Some(pt) = pt {
                        if !pt.pt_uuid.is_empty() {
                            tags.push((b"PTUUID".to_vec(), pt.pt_uuid));
                        }
                        tags.push((b"PTTYPE".to_vec(), pt.scheme.to_vec()));
                    }
                }

                if tags.is_empty() {
                    if let Some(ci) = cache_idx {
                        cache_entries.remove(ci);
                        cache_changed = true;
                    }
                    continue;
                }

                let new_ce = CacheEntry {
                    devname: dev.clone(),
                    devno: st.rdev,
                    time_sec: now.0,
                    time_usec: now.1 / 1000,
                    pri: 0,
                    tags: tags.clone(),
                };
                if let Some(ci) = cache_idx {
                    cache_entries[ci] = new_ce;
                } else {
                    cache_entries.push(new_ce);
                }
                cache_changed = true;
            }
        } else {
            let Ok(fd) = sys.open_ro_flags(dev, true) else {
                continue;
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
                tags.push((b"MINIMUM_IO_SIZE".to_vec(), b"512".to_vec()));
                tags.push((b"PHYSICAL_SECTOR_SIZE".to_vec(), b"512".to_vec()));
                tags.push((b"LOGICAL_SECTOR_SIZE".to_vec(), b"512".to_vec()));
            }
            if lowprobe_sb || !iolimits {
                let sbs = probe_superblocks_with_opts(
                    dev_size,
                    &[],
                    session_offset,
                    true,
                    &usages_pair,
                    &types_pair,
                    |off, buf| read_device_slice(sys, fd, offset, off, buf),
                );
                if sbs.len() > 1 {
                    let _ = sys.close_fd(fd);
                    exit_code = 8;
                    break;
                }
                if let Some(sb) = sbs.first() {
                    tags.extend(collect_tags(sb, false));
                } else if usages_filter.is_empty() && types_filter.is_empty() {
                    if let Some(pt) = probe_partition_table(dev_size, 512, &[], None, |off, buf| {
                        read_device_slice(sys, fd, offset, off, buf)
                    }) {
                        if !pt.pt_uuid.is_empty() {
                            tags.push((b"PTUUID".to_vec(), pt.pt_uuid));
                        }
                        tags.push((b"PTTYPE".to_vec(), pt.scheme.to_vec()));
                    }
                }
            }
            let _ = sys.close_fd(fd);
        }

        if let Some((ref tk, ref tv)) = search_token {
            if !tags.iter().any(|(k, v)| k == tk && v == tv) {
                continue;
            }
        }

        let filtered: Vec<(Vec<u8>, Vec<u8>)> = tags
            .into_iter()
            .filter(|(k, _)| show_tags.is_empty() || list_contains(&show_tags, k))
            .collect();
        if filtered.is_empty() && out_fmt != OutputFmt::Device {
            continue;
        }

        exit_code = 0;
        matched_items.push((dev.clone(), filtered));
        if list_one {
            break;
        }
    }

    if cache_changed && !lowprobe && !eval {
        flush_cache_file(sys, &cache_path, &cache_entries);
    }

    if matched_items.is_empty() && out_fmt != OutputFmt::Json {
        return exit_code;
    }

    let rendered = format_output(&matched_items, out_fmt, raw_chars, eval);
    if !rendered.is_empty() && write_stdout_checked(sys, program_name, &rendered, 4).is_err() {
        return 4;
    }
    if matched_items.is_empty() {
        exit_code
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;

    #[test]
    fn formats_match_upstream_output_samples() {
        let items = vec![(
            b"blkid-output.img".to_vec(),
            vec![
                (b"LABEL".to_vec(), b"t\xc3\xa9s\"'\n t".to_vec()),
                (b"FSSIZE".to_vec(), b"4096".to_vec()),
                (b"VERSION".to_vec(), b"2".to_vec()),
                (b"ENDIANNESS".to_vec(), b"LITTLE".to_vec()),
                (b"TYPE".to_vec(), b"cramfs".to_vec()),
                (b"USAGE".to_vec(), b"filesystem".to_vec()),
            ],
        )];

        assert_eq!(
            String::from_utf8(format_output(&items, OutputFmt::Udev, false, false)).unwrap(),
            "ID_FS_LABEL=tés\"'_t\nID_FS_LABEL_ENC=tés\\x22\\x27\\x0a\\x20t\nID_FS_FSSIZE=4096\nID_FS_VERSION=2\nID_FS_ENDIANNESS=LITTLE\nID_FS_TYPE=cramfs\nID_FS_USAGE=filesystem\n"
        );
        assert_eq!(
            String::from_utf8(format_output(&items, OutputFmt::Export, false, false)).unwrap(),
            "DEVNAME=blkid-output.img\nLABEL=tM-CM-)s\\\"\\'^J\\ t\nFSSIZE=4096\nVERSION=2\nENDIANNESS=LITTLE\nTYPE=cramfs\nUSAGE=filesystem\n"
        );
        assert_eq!(
            String::from_utf8(format_output(&items, OutputFmt::Full, false, false)).unwrap(),
            "blkid-output.img: LABEL=\"tM-CM-)s\\\"'^J t\" FSSIZE=\"4096\" VERSION=\"2\" ENDIANNESS=\"LITTLE\" TYPE=\"cramfs\" USAGE=\"filesystem\"\n"
        );
        assert_eq!(
            String::from_utf8(format_output(&items, OutputFmt::Json, false, false)).unwrap(),
            "{\n   \"blkid\": [\n      {\n         \"device\": \"blkid-output.img\",\n         \"label\": \"tés\\\"'\\n t\",\n         \"fssize\": \"4096\",\n         \"version\": \"2\",\n         \"endianness\": \"LITTLE\",\n         \"type\": \"cramfs\",\n         \"usage\": \"filesystem\"\n      }\n   ]\n}\n"
        );
    }

    #[test]
    fn cache_xml_roundtrip_handles_embedded_newline_and_quotes() {
        let entry = CacheEntry {
            devname: b"/tmp/blkid-output.img".to_vec(),
            devno: 0x0801,
            time_sec: 1700000000,
            time_usec: 123456,
            pri: 0,
            tags: vec![
                (b"LABEL".to_vec(), b"t\xc3\xa9s\"'\n t".to_vec()),
                (b"TYPE".to_vec(), b"cramfs".to_vec()),
            ],
        };
        let xml = format_cache_xml(&[entry.clone()]);
        let parsed = parse_cache_xml(&xml);
        assert_eq!(parsed, vec![entry]);
    }
}
