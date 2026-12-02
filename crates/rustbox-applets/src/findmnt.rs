// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warnx, parse_ul_pid_or_err, parse_ul_s32_or_err, scols_column_width,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 31] = [
    OptSpec { long: "tab-file", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
    OptSpec { long: "mtab", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "kernel", short: None, arg_kind: OptArgKind::Optional, val: 256 },
    OptSpec { long: "task", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "poll", short: Some(b'p'), arg_kind: OptArgKind::Optional, val: b'p' as i32 },
    OptSpec { long: "fstab", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "all", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "direction", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "first-only", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "invert", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "id", short: None, arg_kind: OptArgKind::Required, val: 257 },
    OptSpec { long: "uniq-id", short: None, arg_kind: OptArgKind::Required, val: 258 },
    OptSpec { long: "pseudo", short: None, arg_kind: OptArgKind::None, val: 259 },
    OptSpec { long: "filter", short: Some(b'Q'), arg_kind: OptArgKind::Required, val: b'Q' as i32 },
    OptSpec { long: "mountpoint", short: Some(b'M'), arg_kind: OptArgKind::Required, val: b'M' as i32 },
    OptSpec { long: "shadowed", short: None, arg_kind: OptArgKind::None, val: 260 },
    OptSpec { long: "submounts", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "real", short: None, arg_kind: OptArgKind::None, val: 261 },
    OptSpec { long: "source", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "target", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b'T' as i32 },
    OptSpec { long: "types", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "uniq", short: Some(b'U'), arg_kind: OptArgKind::None, val: b'U' as i32 },
    OptSpec { long: "ascii", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "nocanonicalize", short: Some(b'C'), arg_kind: OptArgKind::None, val: b'C' as i32 },
    OptSpec { long: "canonicalize", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "df", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
    OptSpec { long: "dfi", short: Some(b'I'), arg_kind: OptArgKind::None, val: b'I' as i32 },
    OptSpec { long: "evaluate", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
];

const EXTRA_SPECS: [OptSpec<'static>; 19] = [
    OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "options", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: 262 },
    OptSpec { long: "pairs", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "tree", short: None, arg_kind: OptArgKind::None, val: 263 },
    OptSpec { long: "notruncate", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "nofsroot", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "timeout", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "verify", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "shell", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
    OptSpec { long: "verbose", short: None, arg_kind: OptArgKind::None, val: 264 },
    OptSpec { long: "vfs-all", short: None, arg_kind: OptArgKind::None, val: 265 },
    OptSpec { long: "hyperlink", short: None, arg_kind: OptArgKind::Optional, val: 266 },
    OptSpec { long: "list-columns", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

const LIST_COLUMNS_TEXT: &[u8] = b"     TARGET <string>        mountpoint
     ACTION <string>        action detected by --poll
      AVAIL <string|number> filesystem size available, use <number> if --bytes is given
       FREQ <integer>       dump(8) period in days [fstab only]
     FSROOT <string>        filesystem root
     FSTYPE <string>        filesystem type
 FS-OPTIONS <string>        FS specific mount options
         ID <integer>       mount ID
  INO.AVAIL <string>        number of available inodes
  INO.TOTAL <string>        total number of inodes
   INO.USED <string>        number of used inodes
   INO.USE% <string>        percentage of INO.USED divided by INO.TOTAL
      LABEL <string>        filesystem label
    MAJ:MIN <string>        major:minor device number
OLD-OPTIONS <string>        old mount options saved by --poll
 OLD-TARGET <string>        old mountpoint saved by --poll
    OPTIONS <string>        all mount options
 OPT-FIELDS <string>        optional mount fields
     PARENT <integer>       mount parent ID
  PARTLABEL <string>        partition label
   PARTUUID <string>        partition UUID
     PASSNO <integer>       pass number on parallel fsck(8) [fstab only]
PROPAGATION <string>        VFS propagation flags
       SIZE <string|number> filesystem size, use <number> if --bytes is given
     SOURCE <string>        source device
    SOURCES <string>        all possible source devices
        TID <integer>       task ID
    UNIQ-ID <integer>       mount 64-bit ID (requires --kernel=listmount)
       USED <string|number> filesystem size used, use <number> if --bytes is given
       USE% <string>        filesystem use percentage
       UUID <string>        filesystem UUID
VFS-OPTIONS <string>        VFS specific mount options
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
        "\nUsage:\n {p} [options]\n {p} [options] <device> | <mountpoint>\n {p} [options] <device> <mountpoint>\n {p} [options] [--source <device>] [--target <path> | --mountpoint <dir>]\n\nFind a (mounted) filesystem.\n\nData sources:\n -F, --tab-file <path>  alternative file for -s, -m or -k options\n -m, --mtab             search in table of mounted filesystems\n                          (includes user space mount options)\n -k                     an alias for '--kernel=mountinfo'\n --kernel[=<method>]    search in kernel mount table (default behavior);\n                          <method> is mountinfo or listmount\n -N, --task <tid>       use alternative namespace (/proc/<tid>/mountinfo file)\n -p, --poll[=<list>]    monitor changes in table of mounted filesystems\n -s, --fstab            search in static table of filesystems\n\nData filters:\n -A, --all              disable all built-in filters, print all filesystems\n -d, --direction <word> direction of search, 'forward' or 'backward'\n -f, --first-only       print the first found filesystem only\n -i, --invert           invert the sense of matching\n     --id <num>         filter by mount node ID\n     --uniq-id <num>    filter by mount node 64-bit ID (requires --kernel=listmount)\n     --pseudo           print only pseudo-filesystems\n -Q, --filter <expr>    apply display filter\n -M, --mountpoint <dir> the mountpoint directory\n     --shadowed         print only filesystems over-mounted by another filesystem\n -R, --submounts        print all submounts for the matching filesystems\n     --real             print only real filesystems\n -S, --source <string>  the device to mount (by name, maj:min, \n                          LABEL=, UUID=, PARTUUID=, PARTLABEL=)\n -T, --target <path>    the path to the filesystem to use\n -t, --types <list>     limit the set of filesystems by FS types\n -U, --uniq             ignore filesystems with duplicate target\n\nOptions:\n -a, --ascii            use ASCII chars for tree formatting\n -b, --bytes            print sizes in bytes rather than in human readable format\n -C, --nocanonicalize   don't canonicalize when comparing paths\n -c, --canonicalize     canonicalize printed paths\n -D, --df               imitate the output of df(1)\n -e, --evaluate         convert tags (LABEL,UUID,PARTUUID,PARTLABEL) \n                          to device names\n     --hyperlink[=<when>]\n                        print paths as hyperlinks (always|never|auto)\n -I, --dfi              imitate the output of df(1) with -i option\n -J, --json             use JSON output format\n -l, --list             use list format output\n -n, --noheadings       don't print column headings\n -O, --options <list>   limit the set of filesystems by mount options\n -o, --output <list>    output columns (see --list-columns)\n     --output-all       output all available columns\n -P, --pairs            use key=\"value\" output format\n -r, --raw              use raw output format\n     --tree             enable tree format output if possible\n -u, --notruncate       don't truncate text in columns\n -v, --nofsroot         don't print [/dir] for bind or btrfs mounts\n -w, --timeout <num>    upper limit in milliseconds that --poll will block\n -y, --shell            use column names to be usable as shell variable identifiers\n\n -x, --verify           verify mount table content (default is fstab)\n     --verbose          print more details\n     --vfs-all          print all VFS options\n\n -H, --list-columns     list the available columns\n -h, --help             display this help\n -V, --version          display version\n\nFor more details see findmnt(8).\n"
    )
    .into_bytes()
}

struct MntRow {
    id: String,
    parent: String,
    maj_min: String,
    fsroot: String,
    target: String,
    source: String,
    fstype: String,
    vfs_opts: String,
    fs_opts: String,
    options: String,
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

fn merge_options(vfs: &str, fs: &str) -> String {
    let mut seen: Vec<&str> = Vec::new();
    let mut out: Vec<&str> = Vec::new();
    for tok in vfs.split(',').chain(fs.split(',')) {
        if tok.is_empty() || seen.contains(&tok) {
            continue;
        }
        seen.push(tok);
        out.push(tok);
    }
    out.join(",")
}

fn parse_mountinfo(sys: &dyn Sys, path: &[u8]) -> Vec<MntRow> {
    let data = sys.read_file(path).unwrap_or_default();
    let mut rows = Vec::new();
    for line in data.split(|&b| b == b'\n') {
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
        if lcols.len() < 6 || rcols.len() < 3 {
            continue;
        }
        let target = unescape_octal(lcols[4]);
        let fsroot = unescape_octal(lcols[3]);
        let vfs_opts = String::from(lcols[5]);
        let fstype = unescape_octal(rcols[0]);
        let source = unescape_octal(rcols[1]);
        let fs_opts = String::from(rcols[2]);
        let options = merge_options(&vfs_opts, &fs_opts);
        rows.push(MntRow {
            id: String::from(lcols[0]),
            parent: String::from(lcols[1]),
            maj_min: String::from(lcols[2]),
            fsroot,
            target,
            source,
            fstype,
            vfs_opts,
            fs_opts,
            options,
        });
    }
    rows
}

fn parse_fstab(sys: &dyn Sys, path: &[u8]) -> Vec<MntRow> {
    let data = sys.read_file(path).unwrap_or_default();
    let mut rows = Vec::new();
    for raw_line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(raw_line);
        let t = s.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = t.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        rows.push(MntRow {
            id: String::new(),
            parent: String::new(),
            maj_min: String::new(),
            fsroot: String::from("/"),
            source: unescape_octal(cols[0]),
            target: unescape_octal(cols[1]),
            fstype: String::from(cols[2]),
            vfs_opts: String::from(cols[3]),
            fs_opts: String::new(),
            options: String::from(cols[3]),
        });
    }
    rows
}

fn scols_shellvar_name(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(name.len() + 4);
    if !name.as_bytes()[0].is_ascii_alphabetic() {
        out.push('_');
    }
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            out.push('_');
        }
    }
    if name.ends_with('%') {
        out.push_str("PCT");
    }
    out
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

fn format_mnt_cell(r: &MntRow, col: &str) -> String {
    match col {
        "TARGET" => r.target.clone(),
        "SOURCE" => r.source.clone(),
        "FSTYPE" => r.fstype.clone(),
        "OPTIONS" => r.options.clone(),
        "VFS-OPTIONS" => r.vfs_opts.clone(),
        "FS-OPTIONS" => r.fs_opts.clone(),
        "FSROOT" => r.fsroot.clone(),
        "ID" => r.id.clone(),
        "PARENT" => r.parent.clone(),
        "MAJ:MIN" => r.maj_min.clone(),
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

    let mut source_kind = 0u8; // 0 = kernel, 1 = fstab, 2 = mtab
    let mut tab_file: Option<Vec<u8>> = None;
    let mut task_pid: Option<i32> = None;
    let mut target_filter: Option<String> = None;
    let mut mountpoint_filter: Option<String> = None;
    let mut src_filter: Option<String> = None;
    let mut type_filter: Option<Vec<String>> = None;
    let mut first_only = false;
    let mut noheadings = false;
    let mut raw = false;
    let mut pairs = false;
    let mut json = false;
    let mut invert = false;
    let mut shellvar = false;
    let mut _timeout_ms: Option<i32> = None;
    let mut _verbose = false;
    let mut _vfs_all = false;
    let mut _hyperlink = false;
    let mut cols: Vec<String> = alloc::vec![
        "TARGET".into(),
        "SOURCE".into(),
        "FSTYPE".into(),
        "OPTIONS".into(),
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
                70 => tab_file = arg.map(|a| a.to_vec()),
                115 => source_kind = 1,
                109 => source_kind = 2,
                107 | 256 => source_kind = 0,
                78 => match parse_ul_pid_or_err(prog, arg.unwrap_or(b""), b"invalid TID argument") {
                    Ok(p) => task_pid = Some(p),
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                102 => first_only = true,
                105 => invert = true,
                110 => noheadings = true,
                114 => raw = true,
                80 => pairs = true,
                74 => json = true,
                77 => mountpoint_filter = Some(String::from(String::from_utf8_lossy(arg.unwrap_or(b"")).trim())),
                84 => target_filter = Some(String::from(String::from_utf8_lossy(arg.unwrap_or(b"")).trim())),
                83 => src_filter = Some(String::from(String::from_utf8_lossy(arg.unwrap_or(b"")).trim())),
                116 => {
                    type_filter = Some(
                        String::from_utf8_lossy(arg.unwrap_or(b""))
                            .split(',')
                            .map(|s| String::from(s.trim()))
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
                119 => match parse_ul_s32_or_err(prog, arg.unwrap_or(b""), b"invalid timeout") {
                    Ok(t) => _timeout_ms = Some(t),
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                121 => shellvar = true,
                264 => _verbose = true,
                265 => _vfs_all = true,
                266 => match hyperlink_wanted(prog, arg, sys) {
                    Ok(h) => _hyperlink = h,
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                _ => {}
            },
        }
    }

    if target_filter.is_none() && mountpoint_filter.is_none() && src_filter.is_none() {
        if let Some(op) = parsed.operands.first() {
            let s = String::from(String::from_utf8_lossy(op).as_ref());
            if parsed.operands.len() >= 2 {
                src_filter = Some(s);
                mountpoint_filter = Some(String::from_utf8_lossy(parsed.operands[1]).into_owned());
            } else if s.starts_with('/') {
                target_filter = Some(s);
            } else {
                src_filter = Some(s);
            }
        }
    }

    let mut rows = match source_kind {
        1 => {
            let p = tab_file.unwrap_or_else(|| b"/etc/fstab".to_vec());
            parse_fstab(sys, &p)
        }
        2 => {
            let p = tab_file.unwrap_or_else(|| b"/etc/mtab".to_vec());
            parse_fstab(sys, &p)
        }
        _ => {
            let p = if let Some(ref tf) = tab_file {
                tf.clone()
            } else if let Some(pid) = task_pid {
                format!("/proc/{pid}/mountinfo").into_bytes()
            } else {
                b"/proc/self/mountinfo".to_vec()
            };
            parse_mountinfo(sys, &p)
        }
    };

    if let Some(ref tgt) = target_filter {
        // Find exact match first, otherwise longest prefix match.
        let best_len = rows
            .iter()
            .filter(|r| {
                r.target == "/"
                    || tgt == &r.target
                    || tgt
                        .strip_prefix(&r.target)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .map(|r| r.target.len())
            .max();
        rows.retain(|r| {
            let m = best_len == Some(r.target.len())
                && (r.target == "/"
                    || tgt == &r.target
                    || tgt
                        .strip_prefix(&r.target)
                        .is_some_and(|rest| rest.starts_with('/')));
            if invert { !m } else { m }
        });
    } else if let Some(ref mp) = mountpoint_filter {
        rows.retain(|r| if invert { &r.target != mp } else { &r.target == mp });
    }
    if let Some(ref sf) = src_filter {
        rows.retain(|r| if invert { &r.source != sf } else { &r.source == sf });
    }
    if let Some(ref tf) = type_filter {
        rows.retain(|r| {
            let hit = tf.iter().any(|t| t == &r.fstype);
            if invert { !hit } else { hit }
        });
    }
    if first_only && rows.len() > 1 {
        rows.truncate(1);
    }

    if rows.is_empty() {
        return 1;
    }

    let disp_cols: Vec<String> = if shellvar {
        cols.iter().map(|c| scols_shellvar_name(c)).collect()
    } else {
        cols.clone()
    };

    if json {
        let mut out = String::from("{\n   \"filesystems\": [\n");
        for (ri, r) in rows.iter().enumerate() {
            if ri == 0 {
                out.push_str("      {\n");
            } else {
                out.push_str(",{\n");
            }
            for (ci, col) in cols.iter().enumerate() {
                let val = format_mnt_cell(r, col);
                let key = disp_cols[ci].to_ascii_lowercase();
                let comma = if ci + 1 < cols.len() { "," } else { "" };
                out.push_str(&format!("         \"{key}\": \"{val}\"{comma}\n"));
            }
            out.push_str("      }");
        }
        out.push_str("\n   ]\n}\n");
        return emit_out(sys, prog, out.as_bytes());
    }

    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|r| cols.iter().map(|c| format_mnt_cell(r, c)).collect())
        .collect();
    let mut out = String::new();
    if pairs || raw {
        if raw && !noheadings {
            out.push_str(&disp_cols.join(" "));
            out.push('\n');
        }
        for row in &table {
            if pairs {
                let parts: Vec<String> = disp_cols
                    .iter()
                    .enumerate()
                    .map(|(i, c)| format!("{c}=\"{}\"", row[i]))
                    .collect();
                out.push_str(&parts.join(" "));
                out.push('\n');
            } else {
                out.push_str(&row.join(" "));
                out.push('\n');
            }
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let widths: Vec<usize> = (0..disp_cols.len())
        .map(|ci| {
            let wmax = table.iter().map(|r| r[ci].len()).max().unwrap_or(0);
            scols_column_width(wmax, disp_cols[ci].len(), 0, noheadings)
        })
        .collect();
    if !noheadings {
        for (ci, h) in disp_cols.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            if ci + 1 == disp_cols.len() {
                out.push_str(h);
            } else {
                out.push_str(&format!("{h:<w$}", w = widths[ci]));
            }
        }
        out.push('\n');
    }
    for row in &table {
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
