// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::scols_filter::{Filter, ScolsCell, ScolsDataType};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warnx, scols_column_width, scols_escape_json,
    scols_escape_pairs, scols_escape_raw, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 37] = [
    OptSpec { long: "noempty", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "discard", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
    OptSpec { long: "dedup", short: Some(b'E'), arg_kind: OptArgKind::Required, val: b'E' as i32 },
    OptSpec { long: "include", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "merge", short: Some(b'M'), arg_kind: OptArgKind::None, val: b'M' as i32 },
    OptSpec { long: "output-all", short: Some(b'O'), arg_kind: OptArgKind::None, val: b'O' as i32 },
    OptSpec { long: "pairs", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "filter", short: Some(b'Q'), arg_kind: OptArgKind::Required, val: b'Q' as i32 },
    OptSpec { long: "scsi", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "nvme", short: Some(b'N'), arg_kind: OptArgKind::None, val: b'N' as i32 },
    OptSpec { long: "virtio", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "tree", short: Some(b'T'), arg_kind: OptArgKind::Optional, val: b'T' as i32 },
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "nodeps", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "exclude", short: Some(b'e'), arg_kind: OptArgKind::Required, val: b'e' as i32 },
    OptSpec { long: "fs", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "ascii", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "perms", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "paths", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "inverse", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "topology", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "sort", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    OptSpec { long: "shell", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
    OptSpec { long: "zoned", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "sysroot", short: None, arg_kind: OptArgKind::Required, val: 256 },
    OptSpec { long: "highlight", short: None, arg_kind: OptArgKind::Required, val: 257 },
    OptSpec { long: "hyperlink", short: None, arg_kind: OptArgKind::Optional, val: 258 },
    OptSpec { long: "ct-filter", short: None, arg_kind: OptArgKind::Required, val: 259 },
    OptSpec { long: "ct", short: None, arg_kind: OptArgKind::Required, val: 260 },
    OptSpec { long: "properties-by", short: None, arg_kind: OptArgKind::Required, val: 261 },
];

const EXTRA_SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "list-columns", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

const LIST_COLUMNS_TEXT: &[u8] = b"        NAME <string>        device name
   ALIGNMENT <integer>       alignment offset
     ID-LINK <string>        the shortest udev /dev/disk/by-id link name
          ID <string>        udev ID (based on ID-LINK)
    DISC-ALN <integer>       discard alignment offset
         DAX <boolean>       dax-capable device
   DISC-GRAN <string|number> discard granularity, use <number> if --bytes is given
    DISK-SEQ <integer>       disk sequence number
    DISC-MAX <string|number> discard max bytes, use <number> if --bytes is given
   DISC-ZERO <boolean>       discard zeroes data
     FSAVAIL <string|number> filesystem size available for unprivileged users, use <number> if --bytes is given
     FSROOTS <string>        mounted filesystem roots
      FSSIZE <string|number> filesystem size, use <number> if --bytes is given
      FSTYPE <string>        filesystem type
      FSUSED <string|number> filesystem size used, use <number> if --bytes is given
      FSUSE% <string>        filesystem use percentage
       FSVER <string>        filesystem version
       GROUP <string>        group name
        HCTL <string>        Host:Channel:Target:Lun for SCSI
     HOTPLUG <boolean>       removable or hotplug device (usb, pcmcia, ...)
       KNAME <string>        internal kernel device name
       LABEL <string>        filesystem LABEL
     LOG-SEC <integer>       logical sector size
     MAJ:MIN <string>        major:minor device number
         MAJ <string>        major device number
         MIN <string>        minor device number
      MIN-IO <integer>       minimum I/O size
        MODE <string>        device node permissions
       MODEL <string>        device identifier
          MQ <string>        device queues
      OPT-IO <integer>       optimal I/O size
       OWNER <string>        user name
   PARTFLAGS <string>        partition flags
   PARTLABEL <string>        partition LABEL
       PARTN <integer>       partition number as read from the partition table
    PARTTYPE <string>        partition type code or UUID
PARTTYPENAME <string>        partition type name
    PARTUUID <string>        partition UUID
        PATH <string>        path to the device node
     PHY-SEC <integer>       physical sector size
      PKNAME <string>        internal parent kernel device name
      PTTYPE <string>        partition table type
      PTUUID <string>        partition table identifier (usually UUID)
          RA <integer>       read-ahead of the device
        RAND <boolean>       adds randomness
         REV <string>        device revision
          RM <boolean>       removable device
          RO <boolean>       read-only device
        ROTA <boolean>       rotational device
     RQ-SIZE <integer>       request queue size
       SCHED <string>        I/O scheduler name
      SERIAL <string>        disk serial number
        SIZE <string|number> size of the device, use <number> if --bytes is given
       START <integer>       partition start offset (in 512-byte sectors)
       STATE <string>        state of the device
  SUBSYSTEMS <string>        de-duplicated chain of subsystems
  MOUNTPOINT <string>        where the device is mounted
 MOUNTPOINTS <string>        all locations where device is mounted
        TRAN <string>        device transport type
        TYPE <string>        device type
        UUID <string>        filesystem UUID
      VENDOR <string>        device vendor
       WSAME <string|number> write same max bytes, use <number> if --bytes is given
         WWN <string>        unique storage identifier
       ZONED <string>        zone model
     ZONE-SZ <string|number> zone size, use <number> if --bytes is given
  ZONE-WGRAN <string|number> zone write granularity, use <number> if --bytes is given
    ZONE-APP <string|number> zone append max bytes, use <number> if --bytes is given
     ZONE-NR <integer>       number of zones
   ZONE-OMAX <integer>       maximum number of open zones
   ZONE-AMAX <integer>       maximum number of active zones
";

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [<device> ...]\n\nList information about block devices.\n\nOptions:\n -A, --noempty        don't print empty devices\n -D, --discard        print discard capabilities\n -E, --dedup <column> de-duplicate output by <column>\n -I, --include <list> show only devices with specified major numbers\n -J, --json           use JSON output format\n -M, --merge          group parents of sub-trees (RAIDs, Multi-path)\n -O, --output-all     output all columns\n -P, --pairs          use key=\"value\" output format\n -Q, --filter <expr>  print only lines matching the expression\n     --highlight <expr> colorize lines matching the expression\n     --ct-filter <expr> restrict the next counter\n     --ct <name>[:<param>[:<func>]] define a custom counter\n -S, --scsi           output info about SCSI devices\n -N, --nvme           output info about NVMe devices\n -v, --virtio         output info about virtio devices\n -T, --tree[=<column>] use tree format output\n -a, --all            print all devices\n -b, --bytes          print SIZE in bytes instead of a human-readable format\n -d, --nodeps         don't print slaves or holders\n -e, --exclude <list> exclude devices by major number (default: RAM disks)\n -f, --fs             output info about filesystems\n     --hyperlink[=<when>]\n                      print paths as hyperlinks (always|never|auto)\n -i, --ascii          use ascii characters only\n -l, --list           use list format output\n -m, --perms          output info about permissions\n -n, --noheadings     don't print headings\n -o, --output <list>  output columns (see --list-columns)\n -p, --paths          print complete device path\n -r, --raw            use raw output format\n -s, --inverse        inverse dependencies\n -t, --topology       output info about topology\n -w, --width <num>    specifies output width as number of characters\n -x, --sort <column>  sort output by <column>\n -y, --shell          use column names that can be used as shell variables\n -z, --zoned          print zone related information\n     --sysroot <dir>  use specified directory as system root\n     --properties-by <list>\n                      methods used to gather data (default: file,udev,blkid)\n\n -H, --list-columns   list the available columns\n -h, --help           display this help\n -V, --version        display version\n\nFor more details see lsblk(8).\n"
    )
    .into_bytes()
}

#[derive(Clone)]
struct BlkDev {
    name: String,
    kname: String,
    maj: u32,
    min: u32,
    size_bytes: u64,
    ro: String,
    rm: String,
    hotplug: String,
    dev_type: String,
    mountpoints: Vec<String>,
    disc_aln: String,
    disc_gran: Option<u64>,
    disc_max: Option<u64>,
    disc_zero: String,
    ra: String,
    wsame: Option<u64>,
    rand: String,
    state: String,
    rota: String,
    sched: String,
    alignment: String,
    min_io: String,
    opt_io: String,
    phy_sec: String,
    log_sec: String,
    rq_size: String,
    model: String,
    vendor: String,
    rev: String,
    zoned: String,
    zone_sz: Option<u64>,
    zone_nr: String,
    zone_amax: String,
    zone_omax: String,
    zone_app: Option<u64>,
    zone_wgran: Option<u64>,
    has_slaves: bool,
    holder_names: Vec<String>,
    part_children: Vec<usize>,
}

fn join_path(sysroot: &[u8], rel: &str) -> Vec<u8> {
    let mut p = Vec::new();
    if !sysroot.is_empty() && sysroot != b"/" {
        p.extend_from_slice(sysroot);
    }
    p.extend_from_slice(rel.as_bytes());
    p
}

fn read_raw_no_nl(sys: &dyn Sys, sysroot: &[u8], rel: &str) -> Option<String> {
    let data = sys.read_file(&join_path(sysroot, rel)).ok()?;
    let s = String::from_utf8_lossy(&data);
    Some(String::from(s.trim_end_matches(&['\n', '\r'][..])))
}

fn read_trimmed(sys: &dyn Sys, sysroot: &[u8], rel: &str) -> String {
    read_raw_no_nl(sys, sysroot, rel)
        .map(|s| String::from(s.trim()))
        .unwrap_or_default()
}

fn read_attr_inherit(sys: &dyn Sys, sysroot: &[u8], dev_rel: &str, parent_rel: Option<&str>, attr: &str) -> String {
    let v = read_trimmed(sys, sysroot, &format!("{dev_rel}/{attr}"));
    if !v.is_empty() {
        return v;
    }
    if let Some(p) = parent_rel {
        return read_trimmed(sys, sysroot, &format!("{p}/{attr}"));
    }
    String::new()
}

fn format_opt_size(val: Option<u64>, bytes: bool) -> String {
    match val {
        Some(v) if bytes => format!("{v}"),
        Some(v) => String::from_utf8_lossy(&ul_size_to_human(v, false, false, false)).into_owned(),
        None => String::new(),
    }
}

fn parse_scheduler(raw: &str) -> String {
    if let Some(start) = raw.find('[') {
        if let Some(end_rel) = raw[start + 1..].find(']') {
            return String::from(&raw[start + 1..start + 1 + end_rel]);
        }
    }
    String::new()
}

fn scsi_type_name(t: u32) -> &'static str {
    match t {
        0 => "disk",
        1 => "tape",
        2 => "printer",
        3 => "processor",
        4 => "worm",
        5 => "rom",
        6 => "scanner",
        7 => "mo-disk",
        8 => "changer",
        9 => "comm",
        12 => "raid",
        13 => "enclosure",
        14 => "rbc",
        _ => "disk",
    }
}

fn unescape_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && (b'0'..=b'7').contains(&b[i + 1])
            && (b'0'..=b'7').contains(&b[i + 2])
            && (b'0'..=b'7').contains(&b[i + 3])
        {
            let v = ((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn load_mountpoints(sys: &dyn Sys, sysroot: &[u8]) -> (BTreeMap<(u32, u32), Vec<String>>, BTreeMap<String, Vec<String>>) {
    let mut by_mm: BTreeMap<(u32, u32), Vec<String>> = BTreeMap::new();
    let mut by_dev: BTreeMap<String, Vec<String>> = BTreeMap::new();

    if let Ok(mi) = sys.read_file(&join_path(sysroot, "/proc/self/mountinfo")) {
        for line in mi.split(|&b| b == b'\n') {
            let s = String::from_utf8_lossy(line);
            let s = s.trim();
            if s.is_empty() {
                continue;
            }
            let Some((left, right)) = s.split_once(" - ") else {
                continue;
            };
            let lcols: Vec<&str> = left.split(' ').collect();
            let rcols: Vec<&str> = right.split(' ').collect();
            if lcols.len() < 5 || rcols.len() < 2 {
                continue;
            }
            let target = unescape_octal(lcols[4]);
            let src = unescape_octal(rcols[1]);
            if let Some((a, b)) = lcols[2].split_once(':') {
                if let (Ok(maj), Ok(min)) = (a.parse::<u32>(), b.parse::<u32>()) {
                    by_mm.entry((maj, min)).or_default().push(target.clone());
                }
            }
            if let Some(k) = src.strip_prefix("/dev/") {
                by_dev.entry(String::from(k)).or_default().push(target);
            }
        }
    } else if let Ok(ms) = sys.read_file(&join_path(sysroot, "/proc/mounts")) {
        for line in ms.split(|&b| b == b'\n') {
            let s = String::from_utf8_lossy(line);
            let cols: Vec<&str> = s.split_whitespace().collect();
            if cols.len() >= 2 {
                let src = unescape_octal(cols[0]);
                let tgt = unescape_octal(cols[1]);
                if let Some(k) = src.strip_prefix("/dev/") {
                    by_dev.entry(String::from(k)).or_default().push(tgt);
                }
            }
        }
    }

    if let Ok(sw) = sys.read_file(&join_path(sysroot, "/proc/swaps")) {
        for (idx, line) in sw.split(|&b| b == b'\n').enumerate() {
            if idx == 0 {
                continue;
            }
            let s = String::from_utf8_lossy(line);
            let Some(dev) = s.split_whitespace().next() else {
                continue;
            };
            if let Some(k) = dev.strip_prefix("/dev/") {
                by_dev
                    .entry(String::from(k))
                    .or_default()
                    .push(String::from("[SWAP]"));
            }
        }
    }

    (by_mm, by_dev)
}

fn dir_entry_names(sys: &dyn Sys, sysroot: &[u8], rel: &str) -> Vec<String> {
    let Ok(entries) = sys.read_dir(&join_path(sysroot, rel)) else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter_map(|(n, _)| {
            if n == b"." || n == b".." {
                None
            } else {
                Some(String::from_utf8_lossy(&n).into_owned())
            }
        })
        .collect()
}

fn is_right_col(col: &str) -> bool {
    matches!(
        col,
        "RM" | "RO"
            | "SIZE"
            | "DISC-ALN"
            | "DISC-GRAN"
            | "DISC-MAX"
            | "DISC-ZERO"
            | "RA"
            | "REV"
            | "WSAME"
            | "HOTPLUG"
            | "RAND"
            | "ROTA"
            | "ALIGNMENT"
            | "MIN-IO"
            | "OPT-IO"
            | "PHY-SEC"
            | "LOG-SEC"
            | "RQ-SIZE"
            | "PARTN"
            | "START"
            | "MQ"
            | "DAX"
            | "DISK-SEQ"
            | "FSAVAIL"
            | "FSSIZE"
            | "FSUSED"
            | "FSUSE%"
            | "ZONE-SZ"
            | "ZONE-WGRAN"
            | "ZONE-APP"
            | "ZONE-NR"
            | "ZONE-OMAX"
            | "ZONE-AMAX"
    )
}

fn format_blk_cell(d: &BlkDev, pkname: &str, col: &str, bytes: bool, parsable: bool) -> String {
    match col {
        "NAME" => d.name.clone(),
        "KNAME" => d.kname.clone(),
        "PKNAME" => String::from(pkname),
        "MAJ:MIN" => {
            if parsable {
                format!("{}:{}", d.maj, d.min)
            } else {
                format!("{:>3}:{:<3}", d.maj, d.min)
            }
        }
        "MAJ" => format!("{}", d.maj),
        "MIN" => format!("{}", d.min),
        "SIZE" => {
            if bytes {
                format!("{}", d.size_bytes)
            } else {
                String::from_utf8_lossy(&ul_size_to_human(d.size_bytes, false, false, false))
                    .into_owned()
            }
        }
        "RO" => d.ro.clone(),
        "RM" => d.rm.clone(),
        "HOTPLUG" => d.hotplug.clone(),
        "RAND" => d.rand.clone(),
        "STATE" => d.state.clone(),
        "ROTA" => d.rota.clone(),
        "SCHED" => d.sched.clone(),
        "TYPE" => d.dev_type.clone(),
        "PATH" => format!("/dev/{}", d.kname),
        "MOUNTPOINT" => d.mountpoints.last().cloned().unwrap_or_default(),
        "MOUNTPOINTS" => d.mountpoints.join("\n"),
        "DISC-ALN" => d.disc_aln.clone(),
        "DISC-GRAN" => format_opt_size(d.disc_gran, bytes),
        "DISC-MAX" => format_opt_size(d.disc_max, bytes),
        "DISC-ZERO" => d.disc_zero.clone(),
        "RA" => d.ra.clone(),
        "WSAME" => format_opt_size(d.wsame, bytes),
        "ALIGNMENT" => d.alignment.clone(),
        "MIN-IO" => d.min_io.clone(),
        "OPT-IO" => d.opt_io.clone(),
        "PHY-SEC" => d.phy_sec.clone(),
        "LOG-SEC" => d.log_sec.clone(),
        "RQ-SIZE" => d.rq_size.clone(),
        "MODEL" => d.model.clone(),
        "VENDOR" => d.vendor.clone(),
        "REV" => d.rev.clone(),
        "ZONED" => d.zoned.clone(),
        "ZONE-SZ" => format_opt_size(d.zone_sz, bytes),
        "ZONE-NR" => d.zone_nr.clone(),
        "ZONE-AMAX" => d.zone_amax.clone(),
        "ZONE-OMAX" => d.zone_omax.clone(),
        "ZONE-APP" => format_opt_size(d.zone_app, bytes),
        "ZONE-WGRAN" => format_opt_size(d.zone_wgran, bytes),
        _ => String::new(),
    }
}

fn eval_filter_cell(col_name: &str, d: &BlkDev, pkname: &str) -> ScolsCell {
    let key = col_name.to_ascii_uppercase();
    match key.as_str() {
        "SIZE" => ScolsCell::U64(d.size_bytes),
        "DISC-GRAN" => d.disc_gran.map(ScolsCell::U64).unwrap_or(ScolsCell::Empty(ScolsDataType::U64)),
        "DISC-MAX" => d.disc_max.map(ScolsCell::U64).unwrap_or(ScolsCell::Empty(ScolsDataType::U64)),
        "WSAME" => d.wsame.map(ScolsCell::U64).unwrap_or(ScolsCell::Empty(ScolsDataType::U64)),
        "RM" | "RO" | "HOTPLUG" | "RAND" | "ROTA" | "DISC-ZERO" => {
            let s = format_blk_cell(d, pkname, &key, true, true);
            match s.as_str() {
                "1" | "true" => ScolsCell::Bool(true),
                "0" | "false" => ScolsCell::Bool(false),
                _ => ScolsCell::Empty(ScolsDataType::Bool),
            }
        }
        "DISC-ALN" | "RA" | "ALIGNMENT" | "MIN-IO" | "OPT-IO" | "PHY-SEC" | "LOG-SEC" | "RQ-SIZE" => {
            let s = format_blk_cell(d, pkname, &key, true, true);
            if s.is_empty() {
                ScolsCell::Empty(ScolsDataType::U64)
            } else {
                s.parse::<u64>()
                    .map(ScolsCell::U64)
                    .unwrap_or(ScolsCell::Empty(ScolsDataType::U64))
            }
        }
        _ => ScolsCell::Str(format_blk_cell(d, pkname, &key, true, true).into_bytes()),
    }
}

fn hyperlink_wanted(prog: &[u8], arg: Option<&[u8]>, sys: &dyn Sys) -> Result<bool, Vec<u8>> {
    match arg {
        None | Some(b"auto") => Ok(sys.is_tty(1)),
        Some(b"never") => Ok(false),
        Some(b"always") => Ok(true),
        Some(other) => {
            let msg = format!(
                "invalid argument of --hyperlink: {}",
                String::from_utf8_lossy(other)
            );
            Err(format_ul_warnx(prog, msg.as_bytes()))
        }
    }
}

fn validate_properties_by(prog: &[u8], arg: &[u8]) -> Result<(), Vec<u8>> {
    let s = String::from_utf8_lossy(arg);
    for tok in s.split(',') {
        if tok.is_empty() {
            continue;
        }
        if !matches!(
            tok.to_ascii_lowercase().as_str(),
            "none" | "udev" | "blkid" | "file"
        ) {
            let mut out = format_ul_warnx(
                prog,
                format!("unknown properties probing method: {tok}").as_bytes(),
            );
            out.extend_from_slice(&format_ul_try_help(prog));
            return Err(out);
        }
    }
    Ok(())
}

fn build_dev(
    sys: &dyn Sys,
    sysroot: &[u8],
    rel: &str,
    kname: String,
    is_part: bool,
    parent_rel: Option<&str>,
    by_mm: &BTreeMap<(u32, u32), Vec<String>>,
    by_dev: &BTreeMap<String, Vec<String>>,
) -> BlkDev {
    let maj_min = read_trimmed(sys, sysroot, &format!("{rel}/dev"));
    let (maj, min) = maj_min
        .split_once(':')
        .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
        .unwrap_or((0, 0));
    let sectors: u64 = read_trimmed(sys, sysroot, &format!("{rel}/size"))
        .parse()
        .unwrap_or(0);
    let size_bytes = sectors.saturating_mul(512);
    let ro = {
        let r = read_trimmed(sys, sysroot, &format!("{rel}/ro"));
        if r.is_empty() { String::from("0") } else { r }
    };
    let rm = {
        let r = read_attr_inherit(sys, sysroot, rel, parent_rel, "removable");
        if r.is_empty() { String::from("0") } else { r }
    };
    let link_target = sys
        .readlink(&join_path(sysroot, parent_rel.unwrap_or(rel)))
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let hotplug = if link_target.contains("/usb")
        || link_target.contains("/ieee1394")
        || link_target.contains("/pcmcia")
        || link_target.contains("/mmc")
    {
        String::from("1")
    } else {
        String::from("0")
    };

    let dm_name = read_trimmed(sys, sysroot, &format!("{rel}/dm/name"));
    let name = if !dm_name.is_empty() {
        dm_name.clone()
    } else {
        kname.clone()
    };

    let slaves = dir_entry_names(sys, sysroot, &format!("{rel}/slaves"));
    let holders = dir_entry_names(sys, sysroot, &format!("{rel}/holders"));
    let has_slaves = !slaves.is_empty();
    let is_dm = kname.starts_with("dm-") || !dm_name.is_empty();

    let dev_type = if is_part {
        String::from("part")
    } else if is_dm {
        let dm_uuid = read_trimmed(sys, sysroot, &format!("{rel}/dm/uuid"));
        if let Some(prefix) = dm_uuid.split('-').next().filter(|p| !p.is_empty()) {
            let mut lower = prefix.to_ascii_lowercase();
            if lower.starts_with("part") && lower.len() > 4 {
                lower.truncate(4);
            }
            lower
        } else {
            String::from("dm")
        }
    } else if kname.starts_with("loop") {
        String::from("loop")
    } else if kname.starts_with("md") {
        let lvl = read_trimmed(sys, sysroot, &format!("{rel}/md/level"));
        if lvl.is_empty() {
            String::from("md")
        } else {
            lvl.to_ascii_lowercase()
        }
    } else {
        let dt = read_trimmed(sys, sysroot, &format!("{rel}/device/type"));
        if let Ok(n) = dt.parse::<u32>() {
            String::from(scsi_type_name(n))
        } else {
            String::from("disk")
        }
    };

    let disc_gran = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/discard_granularity")
        .parse::<u64>()
        .ok();
    let disc_max = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/discard_max_bytes")
        .parse::<u64>()
        .ok();
    let disc_aln = {
        let s = read_attr_inherit(sys, sysroot, rel, parent_rel, "discard_alignment");
        if s.is_empty() { String::from("0") } else { s }
    };
    let disc_zero = if disc_gran.unwrap_or(0) > 0 {
        let s = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/discard_zeroes_data");
        if s.is_empty() { String::from("0") } else { s }
    } else {
        String::from("0")
    };

    let ra = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/read_ahead_kb");
    let wsame = Some(
        read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/write_same_max_bytes")
            .parse::<u64>()
            .unwrap_or(0),
    );
    let rand = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/add_random");
    let state = if is_part {
        String::new()
    } else if is_dm {
        match read_trimmed(sys, sysroot, &format!("{rel}/dm/suspended")).as_str() {
            "1" => String::from("suspended"),
            "0" => String::from("running"),
            _ => String::new(),
        }
    } else {
        read_trimmed(sys, sysroot, &format!("{rel}/device/state"))
    };
    let rota = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/rotational");
    let sched_raw = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/scheduler");
    let sched = parse_scheduler(&sched_raw);

    let alignment = read_attr_inherit(sys, sysroot, rel, parent_rel, "alignment_offset");
    let min_io = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/minimum_io_size");
    let opt_io = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/optimal_io_size");
    let phy_sec = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/physical_block_size");
    let log_sec = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/logical_block_size");
    let rq_size = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/nr_requests");

    let (model, vendor, rev) = if !is_part && !has_slaves {
        (
            read_raw_no_nl(sys, sysroot, &format!("{rel}/device/model")).unwrap_or_default(),
            read_raw_no_nl(sys, sysroot, &format!("{rel}/device/vendor")).unwrap_or_default(),
            read_raw_no_nl(sys, sysroot, &format!("{rel}/device/rev")).unwrap_or_default(),
        )
    } else {
        (String::new(), String::new(), String::new())
    };

    let zoned = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/zoned");
    let zone_sz = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/chunk_sectors")
        .parse::<u64>()
        .ok()
        .map(|v| v << 9);
    let zone_nr = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/nr_zones");
    let zone_amax = {
        let v = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/max_active_zones");
        if v.is_empty() { String::from("0") } else { v }
    };
    let zone_omax = {
        let v = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/max_open_zones");
        if v.is_empty() { String::from("0") } else { v }
    };
    let zone_app = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/zone_append_max_bytes")
        .parse::<u64>()
        .ok();
    let zone_wgran = read_attr_inherit(sys, sysroot, rel, parent_rel, "queue/zone_write_granularity")
        .parse::<u64>()
        .ok();

    let mut mountpoints = by_mm.get(&(maj, min)).cloned().unwrap_or_default();
    if mountpoints.is_empty() {
        if let Some(m) = by_dev.get(&kname) {
            mountpoints = m.clone();
        }
    }

    BlkDev {
        name,
        kname,
        maj,
        min,
        size_bytes,
        ro,
        rm,
        hotplug,
        dev_type,
        mountpoints,
        disc_aln,
        disc_gran,
        disc_max,
        disc_zero,
        ra,
        wsame,
        rand,
        state,
        rota,
        sched,
        alignment,
        min_io,
        opt_io,
        phy_sec,
        log_sec,
        rq_size,
        model,
        vendor,
        rev,
        zoned,
        zone_sz,
        zone_nr,
        zone_amax,
        zone_omax,
        zone_app,
        zone_wgran,
        has_slaves,
        holder_names: holders,
        part_children: Vec::new(),
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut all_specs = Vec::with_capacity(SPECS.len() + EXTRA_SPECS.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&EXTRA_SPECS);

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &all_specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut json = false;
    let mut raw = false;
    let mut pairs = false;
    let mut noheadings = false;
    let mut list_only = false;
    let mut nodeps = false;
    let mut all = false;
    let mut bytes = false;
    let mut ascii = false;
    let mut zoned_cols = false;
    let mut discard_cols = false;
    let mut topo_cols = false;
    let mut cols_override = false;
    let mut expr_filter: Option<Filter> = None;
    let mut _highlight: Option<Vec<u8>> = None;
    let mut _hyperlink = false;
    let mut _ct_filter: Option<Vec<u8>> = None;
    let mut _ct: Option<Vec<u8>> = None;
    let mut sysroot: Vec<u8> = Vec::new();
    let mut exclude_majors: Vec<u32> = alloc::vec![1];
    let mut include_majors: Option<Vec<u32>> = None;
    let mut cols: Vec<String> = alloc::vec![
        "NAME".into(),
        "MAJ:MIN".into(),
        "RM".into(),
        "SIZE".into(),
        "RO".into(),
        "TYPE".into(),
        "MOUNTPOINTS".into(),
    ];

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
                72 => return emit_out(sys, prog, LIST_COLUMNS_TEXT),
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                74 => json = true,
                114 => raw = true,
                80 => pairs = true,
                110 => noheadings = true,
                108 => list_only = true,
                84 => list_only = false,
                100 => nodeps = true,
                97 => all = true,
                98 => bytes = true,
                105 => ascii = true,
                256 => sysroot = arg.unwrap_or(b"").to_vec(),
                68 => discard_cols = true,
                116 => topo_cols = true,
                101 => {
                    exclude_majors = String::from_utf8_lossy(arg.unwrap_or(b""))
                        .split(',')
                        .filter_map(|s| s.trim().parse::<u32>().ok())
                        .collect();
                }
                73 => {
                    include_majors = Some(
                        String::from_utf8_lossy(arg.unwrap_or(b""))
                            .split(',')
                            .filter_map(|s| s.trim().parse::<u32>().ok())
                            .collect(),
                    );
                }
                81 => {
                    match Filter::parse(arg.unwrap_or(b"")) {
                        Ok(f) => expr_filter = Some(f),
                        Err(e) => {
                            let _ = emit_stderr(
                                sys,
                                &format_ul_warnx(prog, format!("failed to parse filter: {e}").as_bytes()),
                            );
                            return 1;
                        }
                    }
                }
                111 => {
                    cols_override = true;
                    let s = String::from_utf8_lossy(arg.unwrap_or(b""));
                    if let Some(rest) = s.strip_prefix('+') {
                        for c in rest.split(',').filter(|x| !x.is_empty()) {
                            cols.push(c.to_ascii_uppercase());
                        }
                    } else {
                        cols = s
                            .split(',')
                            .filter(|x| !x.is_empty())
                            .map(|x| x.to_ascii_uppercase())
                            .collect();
                    }
                }
                122 => zoned_cols = true,
                257 => _highlight = arg.map(|a| a.to_vec()),
                258 => match hyperlink_wanted(prog, arg, sys) {
                    Ok(h) => _hyperlink = h,
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                259 => _ct_filter = arg.map(|a| a.to_vec()),
                260 => _ct = arg.map(|a| a.to_vec()),
                261 => {
                    if let Err(e) = validate_properties_by(prog, arg.unwrap_or(b"")) {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                }
                _ => {}
            },
        }
    }

    if !cols_override {
        if zoned_cols {
            cols = alloc::vec![
                "NAME".into(),
                "ZONED".into(),
                "ZONE-SZ".into(),
                "ZONE-NR".into(),
                "ZONE-AMAX".into(),
                "ZONE-OMAX".into(),
                "ZONE-APP".into(),
                "ZONE-WGRAN".into(),
            ];
        } else if discard_cols {
            cols = alloc::vec![
                "NAME".into(),
                "DISC-ALN".into(),
                "DISC-GRAN".into(),
                "DISC-MAX".into(),
                "DISC-ZERO".into(),
            ];
        } else if topo_cols {
            cols = alloc::vec![
                "NAME".into(),
                "ALIGNMENT".into(),
                "MIN-IO".into(),
                "OPT-IO".into(),
                "PHY-SEC".into(),
                "LOG-SEC".into(),
                "ROTA".into(),
                "SCHED".into(),
                "RQ-SIZE".into(),
                "RA".into(),
                "WSAME".into(),
            ];
        }
    }

    let (by_mm, by_dev) = load_mountpoints(sys, &sysroot);
    let block_names = dir_entry_names(sys, &sysroot, "/sys/block");

    let mut all_devs: Vec<BlkDev> = Vec::new();
    let mut kname_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    let mut root_indices: Vec<usize> = Vec::new();

    for dname in block_names {
        let rel = format!("/sys/block/{dname}");
        let mut dev = build_dev(sys, &sysroot, &rel, dname.clone(), false, None, &by_mm, &by_dev);
        if !all && exclude_majors.contains(&dev.maj) {
            continue;
        }
        if let Some(ref inc) = include_majors {
            if !inc.contains(&dev.maj) {
                continue;
            }
        }
        if !all && dev.size_bytes == 0 {
            continue;
        }
        if !parsed.operands.is_empty()
            && !parsed
                .operands
                .iter()
                .any(|op| op.rsplit(|&b| b == b'/').next() == Some(dname.as_bytes()))
        {
            continue;
        }

        let sub_names = dir_entry_names(sys, &sysroot, &rel);
        let mut part_idxs: Vec<(u32, usize)> = Vec::new();
        for pname in sub_names {
            if !pname.starts_with(dname.as_str()) || pname == dname {
                continue;
            }
            let prel = format!("{rel}/{pname}");
            let pno_s = read_trimmed(sys, &sysroot, &format!("{prel}/partition"));
            let Ok(pno) = pno_s.parse::<u32>() else {
                continue;
            };
            let pdev = build_dev(
                sys,
                &sysroot,
                &prel,
                pname.clone(),
                true,
                Some(&rel),
                &by_mm,
                &by_dev,
            );
            let pidx = all_devs.len();
            kname_to_idx.insert(pname, pidx);
            part_idxs.push((pno, pidx));
            all_devs.push(pdev);
        }
        part_idxs.sort_by_key(|&(pno, pi)| (all_devs[pi].maj, all_devs[pi].min, pno));
        dev.part_children = part_idxs.into_iter().map(|(_, pi)| pi).collect();

        let didx = all_devs.len();
        kname_to_idx.insert(dname, didx);
        if nodeps || !dev.has_slaves {
            root_indices.push(didx);
        }
        all_devs.push(dev);
    }

    root_indices.sort_by(|&a, &b| {
        (all_devs[a].maj, all_devs[a].min, &all_devs[a].kname).cmp(&(
            all_devs[b].maj,
            all_devs[b].min,
            &all_devs[b].kname,
        ))
    });

    if json {
        fn emit_json_node(
            out: &mut String,
            idx: usize,
            pk: &str,
            indent: usize,
            cols: &[String],
            bytes: bool,
            nodeps: bool,
            all_devs: &[BlkDev],
            kname_to_idx: &BTreeMap<String, usize>,
            expr_filter: Option<&Filter>,
        ) -> bool {
            let d = &all_devs[idx];
            if let Some(f) = expr_filter {
                if !f.eval(|cn| eval_filter_cell(cn, d, pk)).unwrap_or(false) {
                    return false;
                }
            }
            let mut child_idxs: Vec<usize> = Vec::new();
            if !nodeps {
                child_idxs.extend_from_slice(&d.part_children);
                let mut holder_idxs: Vec<usize> = d
                    .holder_names
                    .iter()
                    .filter_map(|hn| kname_to_idx.get(hn).copied())
                    .collect();
                holder_idxs.sort_by_key(|&hi| (all_devs[hi].maj, all_devs[hi].min));
                child_idxs.extend(holder_idxs);
            }
            let pad = " ".repeat(indent);
            let fpad = " ".repeat(indent + 3);
            let mut children_buf = String::new();
            let mut emitted_children = 0usize;
            for &cidx in &child_idxs {
                let mut tmp = String::new();
                if emit_json_node(
                    &mut tmp,
                    cidx,
                    &d.kname,
                    indent + 6,
                    cols,
                    bytes,
                    nodeps,
                    all_devs,
                    kname_to_idx,
                    expr_filter,
                ) {
                    if emitted_children > 0 {
                        children_buf.push(',');
                    }
                    children_buf.push_str(&tmp);
                    emitted_children += 1;
                }
            }
            out.push_str(&format!("{pad}{{\n"));
            for (ci, col) in cols.iter().enumerate() {
                let val = scols_escape_json(&format_blk_cell(d, pk, col, bytes, true));
                let key = scols_escape_json(&col.to_ascii_lowercase());
                let comma = if ci + 1 < cols.len() || emitted_children > 0 {
                    ","
                } else {
                    ""
                };
                out.push_str(&format!("{fpad}\"{key}\": \"{val}\"{comma}\n"));
            }
            if emitted_children > 0 {
                out.push_str(&format!("{fpad}\"children\": [\n"));
                out.push_str(&children_buf);
                out.push_str(&format!("\n{fpad}]\n"));
            }
            out.push_str(&format!("{pad}}}"));
            true
        }

        let mut out = String::from("{\n   \"blockdevices\": [\n");
        let mut emitted = 0usize;
        for &ri in &root_indices {
            let mut node_buf = String::new();
            if emit_json_node(
                &mut node_buf,
                ri,
                "",
                6,
                &cols,
                bytes,
                nodeps,
                &all_devs,
                &kname_to_idx,
                expr_filter.as_ref(),
            ) {
                if emitted > 0 {
                    out.push(',');
                }
                out.push_str(&node_buf);
                emitted += 1;
            }
        }
        out.push_str("\n   ]\n}\n");
        return emit_out(sys, prog, out.as_bytes());
    }

    let ascii_tree = ascii || locale != LocaleKind::Utf8;
    let sym_branch = if ascii_tree { "|-" } else { "├─" };
    let sym_last = if ascii_tree { "`-" } else { "└─" };
    let sym_vert = if ascii_tree { "| " } else { "│ " };
    let sym_space = "  ";
    let parsable = raw || pairs;

    let mut flat: Vec<Vec<String>> = Vec::new();
    let collect_row = |idx: usize, pk: &str, pfx: &str, flat: &mut Vec<Vec<String>>| -> bool {
        let d = &all_devs[idx];
        if let Some(ref f) = expr_filter {
            if !f.eval(|cn| eval_filter_cell(cn, d, pk)).unwrap_or(false) {
                return false;
            }
        }
        let mut row: Vec<String> = cols
            .iter()
            .map(|c| format_blk_cell(d, pk, c, bytes, parsable))
            .collect();
        if !list_only && !raw && !pairs && !pfx.is_empty() && cols.first().map(|s| s.as_str()) == Some("NAME") {
            row[0] = format!("{pfx}{}", row[0]);
        }
        flat.push(row);
        true
    };

    fn walk_children(
        parent_idx: usize,
        ancestors: &[bool],
        all_devs: &[BlkDev],
        kname_to_idx: &BTreeMap<String, usize>,
        sym_branch: &str,
        sym_last: &str,
        sym_vert: &str,
        sym_space: &str,
        collect: &mut dyn FnMut(usize, &str, &str),
    ) {
        let p = &all_devs[parent_idx];
        let mut child_idxs: Vec<usize> = p.part_children.clone();
        let mut holder_idxs: Vec<usize> = p
            .holder_names
            .iter()
            .filter_map(|hn| kname_to_idx.get(hn).copied())
            .collect();
        holder_idxs.sort_by_key(|&hi| (all_devs[hi].maj, all_devs[hi].min));
        child_idxs.extend(holder_idxs);

        let total = child_idxs.len();
        for (ci, &cidx) in child_idxs.iter().enumerate() {
            let is_last = ci + 1 == total;
            let mut pfx = String::new();
            for &cont in ancestors {
                pfx.push_str(if cont { sym_vert } else { sym_space });
            }
            pfx.push_str(if is_last { sym_last } else { sym_branch });
            collect(cidx, &p.kname, &pfx);

            let mut next_anc = ancestors.to_vec();
            next_anc.push(!is_last);
            walk_children(
                cidx,
                &next_anc,
                all_devs,
                kname_to_idx,
                sym_branch,
                sym_last,
                sym_vert,
                sym_space,
                collect,
            );
        }
    }

    for &ri in &root_indices {
        collect_row(ri, "", "", &mut flat);
        if !nodeps {
            walk_children(
                ri,
                &[],
                &all_devs,
                &kname_to_idx,
                sym_branch,
                sym_last,
                sym_vert,
                sym_space,
                &mut |cidx, pk, pfx| {
                    collect_row(cidx, pk, pfx, &mut flat);
                },
            );
        }
    }

    let mut out = String::new();
    if raw || pairs {
        if raw && !noheadings {
            out.push_str(&cols.join(" "));
            out.push('\n');
        }
        for r in &flat {
            if pairs {
                let parts: Vec<String> = cols
                    .iter()
                    .enumerate()
                    .map(|(i, c)| format!("{c}=\"{}\"", scols_escape_pairs(&r[i])))
                    .collect();
                out.push_str(&parts.join(" "));
            } else {
                let esc: Vec<String> = r.iter().map(|v| scols_escape_raw(v)).collect();
                out.push_str(&esc.join(" "));
            }
            out.push('\n');
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let widths: Vec<usize> = (0..cols.len())
        .map(|ci| {
            let wmax = flat.iter().map(|r| r[ci].chars().count()).max().unwrap_or(0);
            scols_column_width(wmax, cols[ci].len(), 0, noheadings)
        })
        .collect();
    if !noheadings {
        for (ci, h) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let right = is_right_col(h);
            if ci + 1 == cols.len() && !right {
                out.push_str(h);
            } else if right {
                out.push_str(&format!("{h:>w$}", w = widths[ci]));
            } else {
                out.push_str(&format!("{h:<w$}", w = widths[ci]));
            }
        }
        out.push('\n');
    }
    for row in &flat {
        for (ci, cell) in row.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let right = is_right_col(&cols[ci]);
            let char_len = cell.chars().count();
            if ci + 1 == cols.len() && (!right || cell.is_empty()) {
                out.push_str(cell);
            } else if right {
                let pad = widths[ci].saturating_sub(char_len);
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push_str(cell);
            } else {
                out.push_str(cell);
                let pad = widths[ci].saturating_sub(char_len);
                for _ in 0..pad {
                    out.push(' ');
                }
            }
        }
        out.push('\n');
    }
    emit_out(sys, prog, out.as_bytes())
}
