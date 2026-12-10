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
    mountinfo_records, parse_ul_pid_or_err, parse_ul_s32_or_err, JsonColumn, JsonKind, scols_write_json,
    scols_render_pairs, scols_render_table, scols_shellvar_name, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_out, emit_stderr, is_posixly_correct};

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

macro_rules! mount_columns {
    ($($id:ident => $label:literal),+ $(,)?) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Column { $($id),+ }

        impl Column {
            const ALL: &[Self] = &[$(Self::$id),+];
            fn name(self) -> &'static str {
                const NAMES: &[&str] = &[$($label),+];
                NAMES[self as usize]
            }
            fn parse(name: &[u8]) -> Option<Self> {
                Self::ALL.iter().copied().find(|id| name.eq_ignore_ascii_case(id.name().as_bytes()))
            }
        }
    };
}

mount_columns! {
    Target => "TARGET", Action => "ACTION", Avail => "AVAIL",
    Freq => "FREQ", FsRoot => "FSROOT", FsType => "FSTYPE",
    FsOptions => "FS-OPTIONS", Id => "ID", InoAvail => "INO.AVAIL",
    InoTotal => "INO.TOTAL", InoUsed => "INO.USED", InoPercent => "INO.USE%",
    Label => "LABEL", MajMin => "MAJ:MIN", OldOptions => "OLD-OPTIONS",
    OldTarget => "OLD-TARGET", Options => "OPTIONS", OptFields => "OPT-FIELDS",
    Parent => "PARENT", PartLabel => "PARTLABEL", PartUuid => "PARTUUID",
    PassNo => "PASSNO", Propagation => "PROPAGATION", Size => "SIZE",
    Source => "SOURCE", Sources => "SOURCES", Tid => "TID",
    UniqId => "UNIQ-ID", Used => "USED", UsePercent => "USE%",
    Uuid => "UUID", VfsOptions => "VFS-OPTIONS",
}

fn emit_page(sys: &mut dyn Sys, prog: &[u8], columns: bool) -> i32 {
    #[cfg(feature = "fam-kernel-build")]
    let page = {
        use crate::wave32_data::{FINDMNT_COLUMNS, FINDMNT_HELP};
        let template = if columns { &FINDMNT_COLUMNS } else { &FINDMNT_HELP };
        match template.read() {
            Ok(text) => text,
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(prog, b"cannot read help text", errno));
                return 1;
            }
        }
    };
    #[cfg(not(feature = "fam-kernel-build"))]
    let page: &[u8] = if columns {
        include_bytes!("../assets/help/findmnt-columns.txt")
    } else {
        include_bytes!("../assets/help/findmnt.txt")
    };
    if columns || prog == b"findmnt" {
        return emit_out(sys, prog, &page);
    }
    let mut out = Vec::new();
    for line in page.split_inclusive(|&b| b == b'\n') {
        if let Some(usage) = line.strip_prefix(b" findmnt ") {
            out.push(b' ');
            out.extend_from_slice(prog);
            out.push(b' ');
            out.extend_from_slice(usage);
        } else {
            out.extend_from_slice(line);
        }
    }
    emit_out(sys, prog, &out)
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
                id: if rec.id == 0 { String::new() } else { format!("{}", rec.id) },
                parent: if rec.parent_id == 0 { String::new() } else { format!("{}", rec.parent_id) },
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
                fsroot: String::new(),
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

fn is_right_col(col: Column) -> bool {
    matches!(
        col,
        Column::Id | Column::Parent
            | Column::Tid
            | Column::UniqId
            | Column::Freq
            | Column::PassNo
            | Column::Size
            | Column::Used
            | Column::Avail
            | Column::UsePercent
            | Column::InoTotal
            | Column::InoUsed
            | Column::InoAvail
            | Column::InoPercent
    )
}

fn needs_statfs(col: Column) -> bool {
    matches!(
        col,
        Column::Size | Column::Used | Column::Avail | Column::UsePercent | Column::InoTotal | Column::InoUsed | Column::InoAvail | Column::InoPercent
    )
}

fn format_mnt_cell(
    r: &MntRow,
    col: Column,
    nofsroot: bool,
    bytes: bool,
    sfs: Option<&rustbox_sys::StatFsInfo>,
) -> String {
    match col {
        Column::Target => r.target.clone(),
        Column::Source | Column::Sources => {
            if !nofsroot
                && !r.fsroot.is_empty()
                && r.fsroot != "/"
            {
                format!("{}[{}]", r.source, r.fsroot)
            } else {
                r.source.clone()
            }
        }
        Column::FsType => r.fstype.clone(),
        Column::Options => r.options.clone(),
        Column::VfsOptions => r.vfs_opts.clone(),
        Column::FsOptions => r.fs_opts.clone(),
        Column::FsRoot => r.fsroot.clone(),
        Column::Id => r.id.clone(),
        Column::Parent => r.parent.clone(),
        Column::MajMin => r.maj_min.clone(),
        Column::OptFields => r.opt_fields.clone(),
        Column::Propagation => r.propagation.clone(),
        Column::Freq => r.freq.clone(),
        Column::PassNo => r.passno.clone(),
        Column::Tid => r.tid.map(|id| format!("{id}")).unwrap_or_default(),
        Column::Size | Column::Used | Column::Avail | Column::UsePercent => {
            let Some(info) = sfs else {
                return String::new();
            };
            let bsz = if info.frsize > 0 { info.frsize } else { info.bsize };
            let total = info.blocks.saturating_mul(bsz);
            let avail = info.bavail.saturating_mul(bsz);
            let used = info.blocks.saturating_sub(info.bfree).saturating_mul(bsz);
            match col {
                Column::Size => {
                    if bytes {
                        format!("{total}")
                    } else {
                        String::from_utf8_lossy(&ul_size_to_human(total, false, false, false))
                            .into_owned()
                    }
                }
                Column::Used => {
                    if bytes {
                        format!("{used}")
                    } else {
                        String::from_utf8_lossy(&ul_size_to_human(used, false, false, false))
                            .into_owned()
                    }
                }
                Column::Avail => {
                    if bytes {
                        format!("{avail}")
                    } else {
                        String::from_utf8_lossy(&ul_size_to_human(avail, false, false, false))
                            .into_owned()
                    }
                }
                Column::UsePercent => {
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
        Column::InoTotal | Column::InoUsed | Column::InoAvail | Column::InoPercent => {
            let Some(info) = sfs else {
                return String::new();
            };
            let total = info.files;
            let avail = info.ffree;
            let used = total.saturating_sub(avail);
            match col {
                Column::InoTotal => format!("{total}"),
                Column::InoUsed => format!("{used}"),
                Column::InoAvail => format!("{avail}"),
                Column::InoPercent => {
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
    let Some(col) = Column::parse(col_name.as_bytes()) else {
        return ScolsCell::Empty(ScolsDataType::String);
    };
    let value = format_mnt_cell(row, col, nofsroot, true, sfs);
    if json_kind(col, true) == JsonKind::Literal {
        value.parse::<u64>().map_or(ScolsCell::Empty(ScolsDataType::U64), ScolsCell::U64)
    } else {
        ScolsCell::Str(value.into_bytes())
    }
}

fn json_kind(col: Column, bytes: bool) -> JsonKind {
    match col {
        Column::Id | Column::Parent | Column::UniqId | Column::Freq | Column::PassNo | Column::Tid => JsonKind::Literal,
        Column::Size | Column::Used | Column::Avail if bytes => JsonKind::Literal,
        Column::Sources => JsonKind::StringArray,
        _ => JsonKind::Text,
    }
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
    tree: bool,
    include: &mut dyn FnMut(usize) -> Result<bool, i32>,
) -> Result<Vec<VisibleMount>, i32> {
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

    Ok(visible)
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
                return emit_page(sys, prog, false);
            }
            OptEvent::Version => {
                return emit_out(sys, prog, &format_ul_version(prog));
            }
            OptEvent::Option { val, arg } => match val {
                72 => return emit_page(sys, prog, true),
                104 => {
                    return emit_page(sys, prog, false);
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

    let mut cols = Vec::new();
    if output.is_none_or(|o| o.starts_with(b"+")) {
        if output_all {
            cols.extend(Column::ALL.iter().copied().filter(|c| !matches!(c, Column::Action | Column::OldOptions | Column::OldTarget)));
        } else if df_inodes {
            cols.extend([Column::Source, Column::FsType, Column::InoTotal, Column::InoUsed, Column::InoAvail, Column::InoPercent, Column::Target]);
        } else if df {
            cols.extend([Column::Source, Column::FsType, Column::Size, Column::Used, Column::Avail, Column::UsePercent, Column::Target]);
        } else {
            cols.extend([Column::Target, Column::Source, Column::FsType, Column::Options]);
        }
    }
    if let Some(out) = output {
        let mut rest = out.strip_prefix(b"+").unwrap_or(out);
        loop {
            let end = rest.iter().position(|&b| b == b',').unwrap_or(rest.len());
            if end == 0 || cols.len() >= 2 * Column::ALL.len() { return 1; }
            let name = if end + 1 == rest.len() { rest } else { &rest[..end] };
            let Some(col) = Column::parse(name) else {
                emit_stderr(sys, &format_ul_warnx(prog, &[b"unknown column: ", rest].concat()));
                return 1;
            };
            cols.push(col);
            if end == rest.len() { break; }
            rest = &rest[end + 1..];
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

    if let Some(filter) = &expr_filter {
        let mut invalid = false;
        for holder in filter.holders() {
            if Column::parse(holder.as_bytes()).is_none() {
                emit_stderr(sys, &format_ul_warnx(prog, &[b"unknown column: ", holder.as_bytes()].concat()));
                invalid = true;
            }
        }
        if invalid { return 1; }
    }
    let want_statfs = cols.iter().copied().any(needs_statfs)
        || expr_filter.as_ref().is_some_and(|f|
            f.holders().iter().any(|h| Column::parse(h.as_bytes()).is_some_and(needs_statfs)));
    let statfs: Vec<_> = if want_statfs {
        rows.iter().map(|r| sys.statfs_info(r.target.as_bytes()).ok()).collect()
    } else { Vec::new() };
    let stat = |i: usize| statfs.get(i).and_then(Option::as_ref);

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
        filter.eval(|col| eval_filter_cell(col, &rows[i], nofsroot, stat(i)))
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

    let ordered_nodes: Vec<VisibleMount> = if walk {
        let branches = tree && cols.contains(&Column::Target);
        match build_tree_order(&rows, &matched, expand, branches, &mut |i| {
            if expand || matched[i] { passes_expression(i) } else { Ok(false) }
        }) {
            Ok(nodes) => nodes,
            Err(code) => return code,
        }
    } else {
        matched.iter().enumerate().filter(|(_, keep)| **keep)
            .map(|(row_idx, _)| VisibleMount { row_idx, depth: 0, has_sibling: false })
            .collect()
    };

    if ordered_nodes.is_empty() && !json { return 0; }

    let shell_headers: Vec<_>;
    let headers: Vec<&str> = if shellvar {
        shell_headers = cols.iter().map(|c| scols_shellvar_name(c.name())).collect();
        shell_headers.iter().map(String::as_str).collect()
    } else {
        cols.iter().map(|c| c.name()).collect()
    };
    if json {
        let columns: Vec<_> = cols.iter().zip(&headers)
            .map(|(&col, header)| JsonColumn::new(header, json_kind(col, bytes))).collect();
        let result = scols_write_json("filesystems", &columns, ordered_nodes.len(),
            &|i| ordered_nodes[i].depth, true, &mut |i, c| {
                let idx = ordered_nodes[i].row_idx;
                let value = format_mnt_cell(&rows[idx], cols[c], nofsroot, bytes, stat(idx));
                value.into_bytes().into()
            }, &mut |chunk| sys.write_stdout(chunk)).and_then(|()| sys.flush_stdout());
        if let Err(errno) = result {
            emit_stderr(sys, &rustbox_core::diag::format_error(prog, Some(errno), b"write error"));
            return 1;
        }
        return 0;
    }
    let (branch, last, vertical) = if ascii || locale != LocaleKind::Utf8 {
        ("|-", "`-", "| ")
    } else {
        ("├─", "└─", "│ ")
    };
    let mut levels = Vec::new();
    let table: Vec<Vec<String>> = ordered_nodes.iter().map(|node| {
        if node.depth > 0 {
            levels.truncate(node.depth - 1);
            levels.push(if node.has_sibling { branch } else { last });
        }
        let row = cols.iter().copied().map(|col| {
            let value = format_mnt_cell(&rows[node.row_idx], col, nofsroot, bytes, stat(node.row_idx));
            if col == Column::Target && node.depth > 0 { levels.concat() + &value } else { value }
        }).collect();
        if node.depth > 0 { levels[node.depth - 1] = if node.has_sibling { vertical } else { "  " }; }
        row
    }).collect();

    if pairs {
        let out = scols_render_pairs(&headers, &table);
        return emit_out(sys, prog, out.as_bytes());
    }
    let right: Vec<bool> = cols.iter().copied().map(is_right_col).collect();
    let out = scols_render_table(&headers, &right, &[], &table, noheadings, raw);
    emit_out(sys, prog, out.as_bytes())
}
