// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, scols_column_width, ul_size_to_human};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 31] = [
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
    OptSpec { long: "sysroot", short: None, arg_kind: OptArgKind::Required, val: 256 },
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

struct BlkDev {
    name: String,
    kname: String,
    maj_min: String,
    size_bytes: u64,
    ro: String,
    rm: String,
    dev_type: String,
    children: Vec<BlkDev>,
}

fn read_trimmed(sys: &dyn Sys, sysroot: &[u8], rel: &str) -> String {
    let mut p = Vec::new();
    if !sysroot.is_empty() && sysroot != b"/" {
        p.extend_from_slice(sysroot);
    }
    p.extend_from_slice(rel.as_bytes());
    sys.read_file(&p)
        .map(|d| String::from(String::from_utf8_lossy(&d).trim()))
        .unwrap_or_default()
}

fn join_path(sysroot: &[u8], rel: &str) -> Vec<u8> {
    let mut p = Vec::new();
    if !sysroot.is_empty() && sysroot != b"/" {
        p.extend_from_slice(sysroot);
    }
    p.extend_from_slice(rel.as_bytes());
    p
}

fn format_blk_cell(d: &BlkDev, col: &str, bytes: bool) -> String {
    match col {
        "NAME" => d.name.clone(),
        "KNAME" => d.kname.clone(),
        "MAJ:MIN" => d.maj_min.clone(),
        "SIZE" => {
            if bytes {
                format!("{}", d.size_bytes)
            } else {
                String::from_utf8_lossy(&ul_size_to_human(d.size_bytes, false, false, false)).into_owned()
            }
        }
        "RO" => d.ro.clone(),
        "RM" => d.rm.clone(),
        "TYPE" => d.dev_type.clone(),
        "PATH" => format!("/dev/{}", d.kname),
        _ => String::new(),
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut all_specs = Vec::with_capacity(SPECS.len() + EXTRA_SPECS.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&EXTRA_SPECS);

    let parsed = match parse_getopt_long(
        prog,
        args,
        &all_specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut json = false;
    let mut raw = false;
    let mut noheadings = false;
    let mut list_only = false;
    let mut nodeps = false;
    let mut all = false;
    let mut bytes = false;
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
                110 => noheadings = true,
                108 => list_only = true,
                100 => nodeps = true,
                97 => all = true,
                98 => bytes = true,
                256 => sysroot = arg.unwrap_or(b"").to_vec(),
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
                111 => {
                    cols = String::from_utf8_lossy(arg.unwrap_or(b""))
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_uppercase())
                        .collect();
                }
                _ => {}
            },
        }
    }

    let mut entries = sys
        .read_dir(&join_path(&sysroot, "/sys/block"))
        .unwrap_or_default();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut devs: Vec<BlkDev> = Vec::new();
    for (name_bytes, _) in entries {
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let dname = String::from_utf8_lossy(&name_bytes).into_owned();
        if !parsed.operands.is_empty()
            && !parsed
                .operands
                .iter()
                .any(|op| op.rsplit(|&b| b == b'/').next() == Some(name_bytes.as_slice()))
        {
            continue;
        }
        let maj_min = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/dev"));
        let maj = maj_min
            .split(':')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        if !all && exclude_majors.contains(&maj) {
            continue;
        }
        if let Some(ref inc) = include_majors {
            if !inc.contains(&maj) {
                continue;
            }
        }
        let sectors: u64 = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/size"))
            .parse()
            .unwrap_or(0);
        let size_bytes = sectors.saturating_mul(512);
        if !all && size_bytes == 0 {
            continue;
        }
        let ro = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/ro"));
        let rm = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/removable"));
        let hw_type = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/device/type"));
        let dev_type = if hw_type == "5" {
            String::from("rom")
        } else if dname.starts_with("loop") {
            String::from("loop")
        } else {
            String::from("disk")
        };

        let mut children: Vec<(u32, BlkDev)> = Vec::new();
        if !nodeps {
            if let Ok(sub) = sys.read_dir(&join_path(&sysroot, &format!("/sys/block/{dname}"))) {
                for (sname, _) in sub {
                    if !sname.starts_with(name_bytes.as_slice()) || sname == name_bytes {
                        continue;
                    }
                    let pname = String::from_utf8_lossy(&sname).into_owned();
                    let pno_s = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/{pname}/partition"));
                    let Ok(pno) = pno_s.parse::<u32>() else {
                        continue;
                    };
                    let p_secs: u64 = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/{pname}/size"))
                        .parse()
                        .unwrap_or(0);
                    let p_mm = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/{pname}/dev"));
                    let p_ro = read_trimmed(sys, &sysroot, &format!("/sys/block/{dname}/{pname}/ro"));
                    children.push((
                        pno,
                        BlkDev {
                            name: pname.clone(),
                            kname: pname,
                            maj_min: p_mm,
                            size_bytes: p_secs.saturating_mul(512),
                            ro: if p_ro.is_empty() { ro.clone() } else { p_ro },
                            rm: rm.clone(),
                            dev_type: String::from("part"),
                            children: Vec::new(),
                        },
                    ));
                }
            }
            children.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
        }

        devs.push(BlkDev {
            name: dname.clone(),
            kname: dname,
            maj_min,
            size_bytes,
            ro,
            rm,
            dev_type,
            children: children.into_iter().map(|(_, c)| c).collect(),
        });
    }

    if json {
        let mut out = String::from("{\n   \"blockdevices\": [\n");
        for (di, d) in devs.iter().enumerate() {
            if di == 0 {
                out.push_str("      {\n");
            } else {
                out.push_str(",{\n");
            }
            for (ci, col) in cols.iter().enumerate() {
                let val = format_blk_cell(d, col, bytes);
                let key = col.to_ascii_lowercase();
                let more = ci + 1 < cols.len() || (!list_only && !d.children.is_empty());
                let comma = if more { "," } else { "" };
                out.push_str(&format!("         \"{key}\": \"{val}\"{comma}\n"));
            }
            if !list_only && !d.children.is_empty() {
                out.push_str("         \"children\": [\n");
                for (ki, kid) in d.children.iter().enumerate() {
                    if ki == 0 {
                        out.push_str("            {\n");
                    } else {
                        out.push_str(",{\n");
                    }
                    for (ci, col) in cols.iter().enumerate() {
                        let val = format_blk_cell(kid, col, bytes);
                        let key = col.to_ascii_lowercase();
                        let comma = if ci + 1 < cols.len() { "," } else { "" };
                        out.push_str(&format!("               \"{key}\": \"{val}\"{comma}\n"));
                    }
                    out.push_str("            }");
                }
                out.push_str("\n         ]\n");
            }
            out.push_str("      }");
        }
        out.push_str("\n   ]\n}\n");
        return emit_out(sys, prog, out.as_bytes());
    }

    let mut flat: Vec<Vec<String>> = Vec::new();
    for d in &devs {
        flat.push(cols.iter().map(|c| format_blk_cell(d, c, bytes)).collect());
        for kid in &d.children {
            let mut row: Vec<String> = cols.iter().map(|c| format_blk_cell(kid, c, bytes)).collect();
            if !list_only && !raw && cols.first().map(|s| s.as_str()) == Some("NAME") {
                row[0] = format!("├─{}", row[0]);
            }
            flat.push(row);
        }
    }

    let mut out = String::new();
    if raw {
        if !noheadings {
            out.push_str(&cols.join(" "));
            out.push('\n');
        }
        for r in &flat {
            out.push_str(&r.join(" "));
            out.push('\n');
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let widths: Vec<usize> = (0..cols.len())
        .map(|ci| {
            let wmax = flat.iter().map(|r| r[ci].len()).max().unwrap_or(0);
            scols_column_width(wmax, cols[ci].len(), 0, noheadings)
        })
        .collect();
    if !noheadings {
        for (ci, h) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            if ci + 1 == cols.len() {
                out.push_str(h);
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
            if ci + 1 == cols.len() {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{cell:<w$}", w = widths[ci]));
            }
        }
        out.push('\n');
    }
    emit_out(sys, prog, out.as_bytes())
}
