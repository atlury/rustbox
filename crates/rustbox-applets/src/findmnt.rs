// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::scols_filter::{Filter, ScolsCell, ScolsDataType};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warn, format_ul_warnx, matches_fstype_filter, fstab_entries,
    mountinfo_records, parse_ul_pid_or_err, parse_ul_s32_or_err, scols_render_json_table,
    scols_render_pairs, scols_render_table, scols_shellvar_name, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

const SPECS: &[OptSpec<'static>] = &[
    OptSpec::req("tab-file", b'F'),
    OptSpec::flag("mtab", b'm'),
    OptSpec::short_flag(b'k'),
    OptSpec::long_opt("kernel", 256),
    OptSpec::req("task", b'N'),
    OptSpec::opt("poll", b'p'),
    OptSpec::flag("fstab", b's'),
    OptSpec::flag("all", b'A'),
    OptSpec::req("direction", b'd'),
    OptSpec::flag("first-only", b'f'),
    OptSpec::flag("invert", b'i'),
    OptSpec::long_req("id", 257),
    OptSpec::long_req("uniq-id", 258),
    OptSpec::long_flag("pseudo", 259),
    OptSpec::req("filter", b'Q'),
    OptSpec::req("mountpoint", b'M'),
    OptSpec::long_flag("shadowed", 260),
    OptSpec::flag("submounts", b'R'),
    OptSpec::long_flag("real", 261),
    OptSpec::req("source", b'S'),
    OptSpec::req("target", b'T'),
    OptSpec::req("types", b't'),
    OptSpec::flag("uniq", b'U'),
    OptSpec::flag("ascii", b'a'),
    OptSpec::flag("bytes", b'b'),
    OptSpec::flag("nocanonicalize", b'C'),
    OptSpec::flag("canonicalize", b'c'),
    OptSpec::flag("df", b'D'),
    OptSpec::flag("dfi", b'I'),
    OptSpec::flag("evaluate", b'e'),
    OptSpec::flag("json", b'J'),
    OptSpec::flag("list", b'l'),
    OptSpec::flag("noheadings", b'n'),
    OptSpec::req("options", b'O'),
    OptSpec::req("output", b'o'),
    OptSpec::long_flag("output-all", 262),
    OptSpec::flag("pairs", b'P'),
    OptSpec::flag("raw", b'r'),
    OptSpec::long_flag("tree", 263),
    OptSpec::flag("notruncate", b'u'),
    OptSpec::flag("nofsroot", b'v'),
    OptSpec::req("timeout", b'w'),
    OptSpec::flag("verify", b'x'),
    OptSpec::flag("shell", b'y'),
    OptSpec::long_flag("verbose", 264),
    OptSpec::long_flag("vfs-all", 265),
    OptSpec::long_opt("hyperlink", 266),
    OptSpec::flag("list-columns", b'H'),
    OptSpec::short_flag(b'h'),
    OptSpec::short_flag(b'V'),
];

const ALL_COL_NAMES: &[&str] = &[
    "TARGET", "SOURCE", "FSTYPE", "OPTIONS", "VFS-OPTIONS", "FS-OPTIONS", "FSROOT", "ID",
    "PARENT", "MAJ:MIN", "OPT-FIELDS", "PROPAGATION", "FREQ", "PASSNO", "SIZE", "USED", "AVAIL",
    "USE%", "INO.TOTAL", "INO.USED", "INO.AVAIL", "INO.USE%",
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

use crate::common::emit_out;

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options]\n {p} [options] <device> | <mountpoint>\n {p} [options] <device> <mountpoint>\n {p} [options] [--source <device>] [--target <path> | --mountpoint <dir>]\n\nFind a (mounted) filesystem.\n\nData sources:\n -F, --tab-file <path>  alternative file for -s, -m or -k options\n -m, --mtab             search in table of mounted filesystems\n                          (includes user space mount options)\n -k                     an alias for '--kernel=mountinfo'\n --kernel[=<method>]    search in kernel mount table (default behavior);\n                          <method> is mountinfo or listmount\n -N, --task <tid>       use alternative namespace (/proc/<tid>/mountinfo file)\n -p, --poll[=<list>]    monitor changes in table of mounted filesystems\n -s, --fstab            search in static table of filesystems\n\nData filters:\n -A, --all              disable all built-in filters, print all filesystems\n -d, --direction <word> direction of search, 'forward' or 'backward'\n -f, --first-only       print the first found filesystem only\n -i, --invert           invert the sense of matching\n     --id <num>         filter by mount node ID\n     --uniq-id <num>    filter by mount node 64-bit ID (requires --kernel=listmount)\n     --pseudo           print only pseudo-filesystems\n -Q, --filter <expr>    apply display filter\n -M, --mountpoint <dir> the mountpoint directory\n     --shadowed         print only filesystems over-mounted by another filesystem\n -R, --submounts        print all submounts for the matching filesystems\n     --real             print only real filesystems\n -S, --source <string>  the device to mount (by name, maj:min, \n                          LABEL=, UUID=, PARTUUID=, PARTLABEL=)\n -T, --target <path>    the path to the filesystem to use\n -t, --types <list>     limit the set of filesystems by FS types\n -U, --uniq             ignore filesystems with duplicate target\n\nOptions:\n -a, --ascii            use ASCII chars for tree formatting\n -b, --bytes            print sizes in bytes rather than in human readable format\n -C, --nocanonicalize   don't canonicalize when comparing paths\n -c, --canonicalize     canonicalize printed paths\n -D, --df               imitate the output of df(1)\n -e, --evaluate         convert tags (LABEL,UUID,PARTUUID,PARTLABEL) \n                          to device names\n     --hyperlink[=<when>]\n                        print paths as hyperlinks (always|never|auto)\n -I, --dfi              imitate the output of df(1) with -i option\n -J, --json             use JSON output format\n -l, --list             use list format output\n -n, --noheadings       don't print column headings\n -O, --options <list>   limit the set of filesystems by mount options\n -o, --output <list>    output columns (see --list-columns)\n     --output-all       output all available columns\n -P, --pairs            use key=\"value\" output format\n -r, --raw              use raw output format\n     --tree             enable tree format output if possible\n -u, --notruncate       don't truncate text in columns\n -v, --nofsroot         don't print [/dir] for bind or btrfs mounts\n -w, --timeout <num>    upper limit in milliseconds that --poll will block\n -y, --shell            use column names to be usable as shell variable identifiers\n\n -x, --verify           verify mount table content (default is fstab)\n     --verbose          print more details\n     --vfs-all          print all VFS options\n\n -H, --list-columns     list the available columns\n -h, --help             display this help\n -V, --version          display version\n\nFor more details see findmnt(8).\n"
    )
    .into_bytes()
}

#[derive(Clone)]
struct MntRow {
    id_num: Option<u32>,
    parent_num: Option<u32>,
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
    opt_fields: String,
    propagation: String,
    freq: String,
    passno: String,
    tid: Option<i32>,
}

fn merge_options(vfs: &str, fs: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut vfs_has_ro_rw = false;
    for tok in vfs.split(',') {
        if tok.is_empty() {
            continue;
        }
        if tok == "ro" || tok == "rw" {
            vfs_has_ro_rw = true;
        }
        if !out.contains(&tok) {
            out.push(tok);
        }
    }
    for tok in fs.split(',') {
        if tok.is_empty() || out.contains(&tok) {
            continue;
        }
        if vfs_has_ro_rw && (tok == "ro" || tok == "rw") {
            continue;
        }
        out.push(tok);
    }
    out.join(",")
}

fn propagation_from_opt_fields(opt_fields: &str) -> String {
    let mut has_shared = false;
    let mut has_slave = false;
    let mut has_unbindable = false;
    for tok in opt_fields.split_whitespace() {
        if tok.starts_with("shared:") {
            has_shared = true;
        } else if tok.starts_with("master:") {
            has_slave = true;
        } else if tok == "unbindable" {
            has_unbindable = true;
        }
    }
    if has_unbindable {
        String::from("unbindable")
    } else if has_shared && has_slave {
        String::from("shared,slave")
    } else if has_shared {
        String::from("shared")
    } else if has_slave {
        String::from("slave")
    } else {
        String::from("private")
    }
}

fn parse_mountinfo(data: &[u8], tid: Option<i32>) -> impl Iterator<Item = MntRow> {
    mountinfo_records(data)
        .map(move |rec| {
            let vfs_opts = String::from_utf8_lossy(&rec.vfs_opts).into_owned();
            let fs_opts = String::from_utf8_lossy(&rec.fs_opts).into_owned();
            let opt_fields = rec
                .opt_fields
                .iter()
                .map(|f| String::from_utf8_lossy(f).into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            let propagation = propagation_from_opt_fields(&opt_fields);
            let options = merge_options(&vfs_opts, &fs_opts);
            MntRow {
                id_num: u32::try_from(rec.id).ok(),
                parent_num: u32::try_from(rec.parent_id).ok(),
                id: format!("{}", rec.id),
                parent: format!("{}", rec.parent_id),
                maj_min: String::from_utf8_lossy(&rec.maj_min_raw).into_owned(),
                fsroot: String::from_utf8_lossy(&rec.fsroot).into_owned(),
                target: String::from_utf8_lossy(&rec.target).into_owned(),
                source: String::from_utf8_lossy(&rec.source).into_owned(),
                fstype: String::from_utf8_lossy(&rec.fstype).into_owned(),
                vfs_opts,
                fs_opts,
                options,
                opt_fields,
                propagation,
                freq: String::new(),
                passno: String::new(),
                tid,
            }
        })
}

fn parse_fstab(data: &[u8]) -> impl Iterator<Item = MntRow> {
    fstab_entries(data)
        .map(|ent| {
            let opts = String::from_utf8_lossy(&ent.options).into_owned();
            MntRow {
                id_num: None,
                parent_num: None,
                id: String::new(),
                parent: String::new(),
                maj_min: String::new(),
                fsroot: String::from("/"),
                source: String::from_utf8_lossy(&ent.spec).into_owned(),
                target: String::from_utf8_lossy(&ent.mountpoint).into_owned(),
                fstype: String::from_utf8_lossy(&ent.fstype).into_owned(),
                vfs_opts: opts.clone(),
                fs_opts: String::new(),
                options: opts,
                opt_fields: String::new(),
                propagation: String::new(),
                freq: format!("{}", ent.freq),
                passno: format!("{}", ent.passno),
                tid: None,
            }
        })
}

fn read_table(
    sys: &mut dyn Sys,
    path: &[u8],
    kernel: bool,
    budget: &mut rustbox_core::limits::ResourceBudget,
    rows: &mut Vec<MntRow>,
) -> Result<(), i32> {
    let fd = sys.open_file_read(path)?;
    let remaining = budget.max_item_bytes - budget.total_in_bytes;
    let data = crate::common::read_fd_bounded(sys, fd, remaining as usize);
    let resolved = if kernel && data.is_ok() {
        sys.readlink(format!("/proc/self/fd/{fd}").as_bytes()).ok()
    } else {
        None
    };
    let closed = sys.close_fd(fd);
    let data = data?;
    closed?;
    budget.total_in_bytes += data.len() as u64;
    let add = |row| {
        budget.record_entry().map_err(|_| 27)?;
        rows.try_reserve(1).map_err(|_| 12)?;
        rows.push(row);
        Ok(())
    };
    if kernel {
        let tid = resolved.as_deref().unwrap_or(path).rsplit(|&b| b == b'/').nth(1)
            .and_then(|s| core::str::from_utf8(s).ok())
            .and_then(|s| s.parse::<i32>().ok()).filter(|id| *id != 0);
        parse_mountinfo(&data, tid).try_for_each(add)
    } else {
        parse_fstab(&data).try_for_each(add)
    }
}

fn is_pseudo_fstype(fstype: &str) -> bool {
    const TYPES: &str = "anon_inodefs apparmorfs autofs bdev binder binfmt_misc bpf cgroup cgroup2 \
        configfs cpuset debugfs devfs devpts devtmpfs dlmfs dmabuf drm efivarfs fuse fuse.archivemount \
        fuse.avfsd fuse.dumpfs fuse.encfs fuse.gvfs-fuse-daemon fuse.gvfsd-fuse fuse.kio-fuse \
        fuse.lxcfs fuse.portal fuse.rofiles-fuse fuse.vmware-vmblock fuse.xwmfs fusectl hugetlbfs \
        ipathfs mqueue nfsd none nsfs overlay pidfs pipefs proc pstore ramfs resctrl rootfs rpc_pipefs \
        securityfs selinuxfs smackfs sockfs spufs sysfs tmpfs tracefs vboxsf virtiofs";
    TYPES.split(' ').any(|name| name == fstype)
}

fn match_mnt_fstype(fstype: &str, pattern: &str) -> bool {
    matches_fstype_filter(fstype.as_bytes(), Some(pattern.as_bytes()))
}

fn match_mnt_options(optstr: &str, pattern: &str) -> bool {
    let opts: Vec<(&str, Option<&str>)> = optstr
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|tok| match tok.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (tok, None),
        })
        .collect();

    for item in pattern.split(',') {
        if item.is_empty() {
            continue;
        }
        let (no, pat) = if let Some(rest) = item.strip_prefix('+') {
            (false, rest)
        } else if let Some(rest) = item.strip_prefix("no") {
            if rest.is_empty() {
                return false;
            }
            (true, rest)
        } else {
            (false, item)
        };
        if pat.is_empty() {
            continue;
        }
        let (pname, pval) = match pat.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (pat, None),
        };
        let found = opts.iter().any(|&(oname, oval)| {
            oname == pname && match pval {
                None => true,
                Some(pv) => oval == Some(pv),
            }
        });
        if no && found {
            return false;
        }
        if !no && !found {
            return false;
        }
    }
    true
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

fn is_right_col(col: &str) -> bool {
    matches!(
        col,
        "ID" | "PARENT"
            | "TID"
            | "UNIQ-ID"
            | "FREQ"
            | "PASSNO"
            | "SIZE"
            | "USED"
            | "AVAIL"
            | "USE%"
            | "INO.TOTAL"
            | "INO.USED"
            | "INO.AVAIL"
            | "INO.USE%"
    )
}

fn needs_statfs(col: &str) -> bool {
    matches!(
        col,
        "SIZE" | "USED" | "AVAIL" | "USE%" | "INO.TOTAL" | "INO.USED" | "INO.AVAIL" | "INO.USE%"
    )
}

fn format_mnt_cell(
    r: &MntRow,
    col: &str,
    nofsroot: bool,
    bytes: bool,
    sfs: Option<&rustbox_sys::StatFsInfo>,
) -> String {
    match col {
        "TARGET" => r.target.clone(),
        "SOURCE" => {
            if !nofsroot
                && !r.fsroot.is_empty()
                && r.fsroot != "/"
                && !r.source.is_empty()
                && r.source != "none"
            {
                format!("{}[{}]", r.source, r.fsroot)
            } else {
                r.source.clone()
            }
        }
        "FSTYPE" => r.fstype.clone(),
        "OPTIONS" => r.options.clone(),
        "VFS-OPTIONS" => r.vfs_opts.clone(),
        "FS-OPTIONS" => r.fs_opts.clone(),
        "FSROOT" => r.fsroot.clone(),
        "ID" => r.id.clone(),
        "PARENT" => r.parent.clone(),
        "MAJ:MIN" => r.maj_min.clone(),
        "OPT-FIELDS" => r.opt_fields.clone(),
        "PROPAGATION" => r.propagation.clone(),
        "FREQ" => r.freq.clone(),
        "PASSNO" => r.passno.clone(),
        "TID" => r.tid.map(|id| format!("{id}")).unwrap_or_default(),
        "SIZE" | "USED" | "AVAIL" | "USE%" => {
            let Some(info) = sfs else {
                return String::new();
            };
            let bsz = if info.frsize > 0 { info.frsize } else { info.bsize };
            let total = info.blocks.saturating_mul(bsz);
            let avail = info.bavail.saturating_mul(bsz);
            let used = info.blocks.saturating_sub(info.bfree).saturating_mul(bsz);
            match col {
                "SIZE" => {
                    if bytes {
                        format!("{total}")
                    } else {
                        String::from_utf8_lossy(&ul_size_to_human(total, false, false, false))
                            .into_owned()
                    }
                }
                "USED" => {
                    if bytes {
                        format!("{used}")
                    } else {
                        String::from_utf8_lossy(&ul_size_to_human(used, false, false, false))
                            .into_owned()
                    }
                }
                "AVAIL" => {
                    if bytes {
                        format!("{avail}")
                    } else {
                        String::from_utf8_lossy(&ul_size_to_human(avail, false, false, false))
                            .into_owned()
                    }
                }
                "USE%" => {
                    let denom = used.saturating_add(avail);
                    if denom == 0 {
                        String::from("0%")
                    } else {
                        let pct = (used as u128 * 100 + (denom as u128 - 1)) / denom as u128;
                        format!("{pct}%")
                    }
                }
                _ => String::new(),
            }
        }
        "INO.TOTAL" | "INO.USED" | "INO.AVAIL" | "INO.USE%" => {
            let Some(info) = sfs else {
                return String::new();
            };
            let total = info.files;
            let avail = info.ffree;
            let used = total.saturating_sub(avail);
            match col {
                "INO.TOTAL" => format!("{total}"),
                "INO.USED" => format!("{used}"),
                "INO.AVAIL" => format!("{avail}"),
                "INO.USE%" => {
                    if total == 0 {
                        String::from("-")
                    } else {
                        let pct = (used as u128 * 100) / total as u128;
                        format!("{pct}%")
                    }
                }
                _ => String::new(),
            }
        }
        _ => String::new(),
    }
}

fn eval_filter_cell(
    col_name: &str,
    row: &MntRow,
    nofsroot: bool,
    sfs: Option<&rustbox_sys::StatFsInfo>,
) -> ScolsCell {
    let key = col_name.to_ascii_uppercase();
    if matches!(key.as_str(), "ID" | "PARENT" | "FREQ" | "PASSNO" | "TID") {
        let s = format_mnt_cell(row, &key, nofsroot, true, sfs);
        if s.is_empty() {
            return ScolsCell::Empty(ScolsDataType::U64);
        }
        return match s.parse::<u64>() {
            Ok(v) => ScolsCell::U64(v),
            Err(_) => ScolsCell::Empty(ScolsDataType::U64),
        };
    }
    if matches!(key.as_str(), "SIZE" | "USED" | "AVAIL") {
        let s = format_mnt_cell(row, &key, nofsroot, true, sfs);
        return match s.parse::<u64>() {
            Ok(v) => ScolsCell::U64(v),
            Err(_) => ScolsCell::Empty(ScolsDataType::U64),
        };
    }
    let val = format_mnt_cell(row, &key, nofsroot, true, sfs);
    ScolsCell::Str(val.into_bytes())
}

struct TreeNodeOut {
    row_idx: usize,
    prefix: String,
}

fn find_root_idx(rows: &[MntRow]) -> Option<usize> {
    let (mut best_i, mut cur_pid) = (0usize, u32::MAX);
    let mut any = false;
    for (i, r) in rows.iter().enumerate() {
        if let Some(pid) = r.parent_num {
            if !any || pid < cur_pid {
                any = true;
                best_i = i;
                cur_pid = pid;
            }
        }
    }
    if !any {
        return None;
    }
    let mut hops = 0usize;
    while hops < rows.len() {
        let Some(p) = rows[best_i].parent_num else {
            break;
        };
        if let Some(parent_i) = rows
            .iter()
            .position(|r| r.id_num == Some(p) && r.id_num != Some(rows[best_i].id_num.unwrap_or(u32::MAX)))
        {
            best_i = parent_i;
            hops += 1;
        } else {
            break;
        }
    }
    Some(best_i)
}

fn mount_children(rows: &[MntRow]) -> Vec<usize> {
    let mut order: Vec<_> = (0..rows.len()).filter(|&i| rows[i].parent_num.is_some()).collect();
    rustbox_core::sort_indices_by_key(&mut order, |i| (rows[i].parent_num, rows[i].id_num.unwrap_or(u32::MAX)));
    order
}

fn children_of<'a>(parent: &MntRow, rows: &'a [MntRow], order: &'a [usize]) -> &'a [usize] {
    let Some(id) = parent.id_num else { return &[] };
    let start = order.partition_point(|&i| rows[i].parent_num < Some(id));
    let children = &order[start..];
    &children[..children.partition_point(|&i| rows[i].parent_num == Some(id))]
}

struct VisibleMount {
    row_idx: usize,
    depth: usize,
    has_sibling: bool,
}

fn build_tree_order(
    rows: &[MntRow],
    matched: &[bool],
    submounts: bool,
    ascii_tree: bool,
    tree: bool,
    include: &mut dyn FnMut(usize) -> Result<bool, i32>,
) -> Result<Vec<TreeNodeOut>, i32> {
    let child_order = mount_children(rows);
    let mut visited = alloc::vec![false; rows.len()];
    let mut visible: Vec<VisibleMount> = Vec::new();
    let mut last_at_depth: Vec<usize> = Vec::new();
    let mut pending = Vec::new();
    let first = if submounts { None } else { find_root_idx(rows) };
    for root in first.into_iter().chain(0..rows.len()) {
        if visited[root] || (submounts && !matched[root]) {
            continue;
        }
        let mut next = Some((root, 0));
        while let Some((idx, mut depth)) = next {
            if !visited[idx] {
                visited[idx] = true;
                if include(idx)? {
                    if let Some(&previous) = last_at_depth.get(depth) {
                        visible[previous].has_sibling = true;
                    }
                    last_at_depth.truncate(depth);
                    last_at_depth.push(visible.len());
                    visible.push(VisibleMount { row_idx: idx, depth, has_sibling: false });
                    depth += usize::from(tree);
                }
                pending.push((children_of(&rows[idx], rows, &child_order), depth));
            }
            next = loop {
                let Some((siblings, depth)) = pending.pop() else { break None };
                if let Some((&child, rest)) = siblings.split_first() {
                    if !rest.is_empty() {
                        pending.push((rest, depth));
                    }
                    break Some((child, depth));
                }
            };
        }
    }

    let (branch, last, vertical) = if ascii_tree { ("|-", "`-", "| ") } else { ("├─", "└─", "│ ") };
    let mut levels = Vec::new();
    Ok(visible.into_iter().map(|mount| {
        let prefix = if mount.depth == 0 {
            String::new()
        } else {
            levels.truncate(mount.depth - 1);
            levels.push(if mount.has_sibling { branch } else { last });
            let prefix = levels.concat();
            levels[mount.depth - 1] = if mount.has_sibling { vertical } else { "  " };
            prefix
        };
        TreeNodeOut { row_idx: mount.row_idx, prefix }
    }).collect())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        prog,
        args,
        SPECS,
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

    let mut source_kind = 0u8; // 0 = kernel, 1 = fstab, 2 = mtab
    let mut tab_files = Vec::new();
    let mut source_option = None;
    let mut class_option = None;
    let mut pseudo = false;
    let mut real = false;
    let mut df = false;
    let mut all = false;
    let mut target_filter: Option<String> = None;
    let mut mountpoint_filter: Option<String> = None;
    let mut src_filter: Option<String> = None;
    let mut type_filter: Option<String> = None;
    let mut opt_filter: Option<String> = None;
    let mut expr_filter: Option<Filter> = None;
    let mut filter_id: Option<u32> = None;
    let mut first_only = false;
    let mut noheadings = false;
    let mut raw = false;
    let mut pairs = false;
    let mut json = false;
    let mut invert = false;
    let mut shellvar = false;
    let mut ascii = false;
    let mut bytes = false;
    let mut nofsroot = false;
    let mut submounts = false;
    let mut list_mode = false;
    let mut force_tree = false;
    let mut _timeout_ms: Option<i32> = None;
    let mut _verbose = false;
    let mut _vfs_all = false;
    let mut _hyperlink = false;
    let mut df_inodes = false;
    let mut output_all = false;
    let mut output = None;

    for ev in parsed.events {
        if let OptEvent::Option { val, .. } = ev {
            let group = match val {
                78 => Some((&mut source_option, "--task")),
                107 => Some((&mut source_option, "-k")),
                109 => Some((&mut source_option, "--mtab")),
                115 => Some((&mut source_option, "--fstab")),
                259 => Some((&mut class_option, "--pseudo")),
                261 => Some((&mut class_option, "--real")),
                _ => None,
            };
            if let Some((slot, name)) = group
                && let Some(prev) = slot.replace(name)
                && prev != name
            {
                let msg = format!("options {prev} and {name} cannot be combined");
                emit_stderr(sys, &format_ul_warnx(prog, msg.as_bytes()));
                return 1;
            }
        }
        match ev {
            OptEvent::Help => {
                return emit_out(sys, prog, &format_help(prog));
            }
            OptEvent::Version => {
                return emit_out(sys, prog, &format_ul_version(prog));
            }
            OptEvent::Option { val, arg } => match val {
                72 => return emit_out(sys, prog, LIST_COLUMNS_TEXT),
                104 => {
                    return emit_out(sys, prog, &format_help(prog));
                }
                86 => {
                    return emit_out(sys, prog, &format_ul_version(prog));
                }
                70 => tab_files.push(arg.unwrap_or_default().to_vec()),
                65 => all = true,
                259 => pseudo = true,
                261 => real = true,
                115 => source_kind = 1,
                109 => source_kind = 2,
                107 | 256 => source_kind = 0,
                78 => match parse_ul_pid_or_err(prog, arg.unwrap_or(b""), b"invalid TID argument") {
                    Ok(pid) => {
                        source_kind = 0;
                        tab_files.push(format!("/proc/{pid}/mountinfo").into_bytes());
                    }
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                97 => ascii = true,
                98 => bytes = true,
                68 | 73 => {
                    df = true;
                    df_inodes |= val == 73;
                    list_mode = true;
                }
                108 => list_mode = true,
                263 => force_tree = true,
                102 => first_only = true,
                105 => invert = true,
                110 => noheadings = true,
                114 => raw = true,
                80 => pairs = true,
                74 => json = true,
                118 => nofsroot = true,
                82 => submounts = true,
                77 => mountpoint_filter = Some(String::from(String::from_utf8_lossy(arg.unwrap_or(b"")).trim())),
                84 => target_filter = Some(String::from(String::from_utf8_lossy(arg.unwrap_or(b"")).trim())),
                83 => src_filter = Some(String::from(String::from_utf8_lossy(arg.unwrap_or(b"")).trim())),
                116 => type_filter = Some(String::from(String::from_utf8_lossy(arg.unwrap_or(b"")).trim())),
                79 => opt_filter = Some(String::from(String::from_utf8_lossy(arg.unwrap_or(b"")).trim())),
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
                257 => {
                    if let Ok(n) = String::from_utf8_lossy(arg.unwrap_or(b"")).trim().parse::<u32>() {
                        filter_id = Some(n);
                    }
                }
                111 => output = arg,
                262 => output_all = true,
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

    let default_cols: &[&str] = if output_all {
        ALL_COL_NAMES
    } else if df_inodes {
        &["SOURCE", "FSTYPE", "INO.TOTAL", "INO.USED", "INO.AVAIL", "INO.USE%", "TARGET"]
    } else if df {
        &["SOURCE", "FSTYPE", "SIZE", "USED", "AVAIL", "USE%", "TARGET"]
    } else {
        &["TARGET", "SOURCE", "FSTYPE", "OPTIONS"]
    };
    let mut cols = Vec::new();
    if output.is_none_or(|o| o.starts_with(b"+")) {
        cols.extend(default_cols.iter().map(|&c| String::from(c)));
    }
    if let Some(out) = output {
        let text = String::from_utf8_lossy(out.strip_prefix(b"+").unwrap_or(out));
        cols.extend(text.split(',').filter(|c| !c.is_empty()).map(str::to_ascii_uppercase));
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

    if tab_files.is_empty() {
        let default: &[u8] = match source_kind {
            1 => b"/etc/fstab",
            2 => b"/etc/mtab",
            _ => b"/proc/self/mountinfo",
        };
        tab_files.push(default.to_vec());
    }
    let single_table = tab_files.len() == 1;
    let mut budget = crate::security_gate::resource_budget_for_env(b"findmnt", sys);
    let mut rows = Vec::new();
    for path in tab_files {
        if let Err(errno) = read_table(sys, &path, source_kind == 0, &mut budget, &mut rows) {
            emit_stderr(sys, &format_ul_warn(prog, &[b"can't read ", path.as_slice()].concat(), errno));
            return 1;
        }
    }

    if rows.is_empty() {
        return 1;
    }

    let want_statfs = cols.iter().any(|c| needs_statfs(c))
        || expr_filter
            .as_ref()
            .is_some_and(|f| f.holders().iter().any(|h| needs_statfs(&h.to_ascii_uppercase())));
    let mut sfs_cache: Vec<Option<rustbox_sys::StatFsInfo>> = alloc::vec![None; rows.len()];
    if want_statfs {
        for (i, r) in rows.iter().enumerate() {
            sfs_cache[i] = sys.statfs_info(r.target.as_bytes()).ok();
        }
    }

    let best_target_len = target_filter.as_ref().and_then(|tgt| {
        rows.iter()
            .filter(|r| {
                r.target == "/"
                    || tgt == &r.target
                    || tgt
                        .strip_prefix(&r.target)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .map(|r| r.target.len())
            .max()
    });

    let addressed = target_filter.is_some() || mountpoint_filter.is_some() || src_filter.is_some();
    let filtered = addressed || type_filter.is_some() || opt_filter.is_some() || filter_id.is_some()
        || (!all && (pseudo || real || df));
    let expand = submounts && filtered;
    let tree = single_table && source_kind == 0 && (force_tree || (!list_mode && !raw && !pairs
        && (expand || (!first_only && !addressed))));
    let whole_tree = tree && !expand;
    let walk = whole_tree || expand;
    let lookup_source = !whole_tree && first_only && src_filter.is_some()
        && type_filter.is_none() && opt_filter.is_none() && filter_id.is_none();
    let mut passes_expression = |i: usize| -> Result<bool, i32> {
        let Some(filter) = &expr_filter else { return Ok(true) };
        filter.eval(|col| eval_filter_cell(col, &rows[i], nofsroot, sfs_cache[i].as_ref()))
            .map_err(|error| {
                emit_stderr(sys, &format_ul_warnx(prog, format!("failed to apply filter: {error}").as_bytes()));
                1
            })
    };
    let mut matched = alloc::vec![false; rows.len()];
    for (i, r) in rows.iter().enumerate() {
        let target_matches = target_filter.as_ref().is_none_or(|tgt| {
            best_target_len == Some(r.target.len()) && (r.target == "/" || tgt == &r.target
                || tgt.strip_prefix(&r.target).is_some_and(|rest| rest.starts_with('/')))
        });
        let class_matches = || {
            if (!real && !pseudo && (!df || all)) || (df && !all && r.fstype.contains("tmpfs")) {
                return true;
            }
            let is_pseudo = is_pseudo_fstype(&r.fstype);
            (!real || !is_pseudo) && (!pseudo || is_pseudo) && (!df || all || !is_pseudo)
        };
        let source_matches = src_filter.as_ref().is_none_or(|sf| &r.source == sf);
        let mut ok = if lookup_source {
            source_matches
        } else if !filtered && !whole_tree {
            true
        } else {
            invert != (target_matches
                && mountpoint_filter.as_ref().is_none_or(|mp| &r.target == mp)
                && source_matches
                && filter_id.is_none_or(|fid| r.id_num == Some(fid))
                && type_filter.as_ref().is_none_or(|tf| match_mnt_fstype(&r.fstype, tf))
                && opt_filter.as_ref().is_none_or(|of| match_mnt_options(&r.options, of))
                && class_matches())
        };
        if ok && !walk {
            ok = match passes_expression(i) {
                Ok(keep) => keep,
                Err(code) => return code,
            };
        }
        matched[i] = ok;
        if first_only && ok && !whole_tree { break; }
    }

    if !whole_tree && !matched.contains(&true) {
        return 1;
    }

    let ordered_nodes: Vec<TreeNodeOut> = if walk {
        let ascii_tree = ascii || locale != LocaleKind::Utf8;
        let branches = tree && !json && cols.iter().any(|c| c == "TARGET");
        match build_tree_order(&rows, &matched, expand, ascii_tree, branches, &mut |i| {
            if expand || matched[i] { passes_expression(i) } else { Ok(false) }
        }) {
            Ok(nodes) => nodes,
            Err(code) => return code,
        }
    } else {
        matched.iter().enumerate().filter(|(_, keep)| **keep)
            .map(|(row_idx, _)| TreeNodeOut { row_idx, prefix: String::new() })
            .collect()
    };

    if ordered_nodes.is_empty() && !json { return 0; }

    let disp_cols: Vec<String> = if shellvar {
        cols.iter().map(|c| scols_shellvar_name(c)).collect()
    } else {
        cols.clone()
    };
    let headers: Vec<&str> = disp_cols.iter().map(String::as_str).collect();

    let table: Vec<Vec<String>> = ordered_nodes
        .iter()
        .map(|node| {
            let r = &rows[node.row_idx];
            let sfs = sfs_cache[node.row_idx].as_ref();
            cols.iter()
                .map(|c| {
                    let val = format_mnt_cell(r, c, nofsroot, bytes, sfs);
                    if !json && c == "TARGET" && !node.prefix.is_empty() {
                        format!("{}{}", node.prefix, val)
                    } else {
                        val
                    }
                })
                .collect()
        })
        .collect();

    if json {
        let out = scols_render_json_table("filesystems", &headers, &[], &table);
        return emit_out(sys, prog, out.as_bytes());
    }
    if pairs {
        let out = scols_render_pairs(&headers, &table);
        return emit_out(sys, prog, out.as_bytes());
    }
    let right: Vec<bool> = cols.iter().map(|c| is_right_col(c)).collect();
    let out = scols_render_table(&headers, &right, &[], &table, noheadings, raw);
    emit_out(sys, prog, out.as_bytes())
}
