// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::acl_xattr::{
    ACL_GROUP, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_UNDEFINED_ID, ACL_USER, ACL_USER_OBJ,
    PosixAclEntry, acl_effective_perm, compute_acl_mask, decode_posix_acl_xattr,
    encode_posix_acl_xattr, has_named_acl_entries, is_minimal_acl, minimal_acl_from_mode,
    mode_with_acl, sort_acl_entries, xquote_path,
};
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::primitives::{AttrOp, FileStat, Sys};

use crate::common::{
    attr_walk, current_locale, emit_out, emit_path_errno, emit_stderr, is_posixly_correct,
    write_stdout_checked,
};

const XATTR_ACL_ACCESS: &[u8] = b"system.posix_acl_access";
const XATTR_ACL_DEFAULT: &[u8] = b"system.posix_acl_default";

const GETFACL_HELP: &[u8] = b"\
getfacl 2.4.0 -- get file access control lists
Usage: getfacl [-aceEsRLPtpndvh] file ...
  -a, --access            display the file access control list only
  -d, --default           display the default access control list only
  -c, --omit-header       do not display the comment header
  -e, --all-effective     print all effective rights
  -E, --no-effective      print no effective rights
  -s, --skip-base         skip files that only have the base entries
  -R, --recursive         recurse into subdirectories
  -L, --logical           logical walk, follow symbolic links
  -P, --physical          physical walk, do not follow symbolic links
  -t, --tabular           use tabular output format
  -n, --numeric           print numeric user/group identifiers
      --one-file-system   don't descend into directories on other filesystems
  -p, --absolute-names    don't strip leading '/' in pathnames
  -v, --version           print version and exit
  -h, --help              this help text\n";

const SETFACL_HELP: &[u8] = b"\
setfacl 2.4.0 -- set file access control lists
Usage: setfacl [-bkndRLP] { -m|-M|-x|-X ... } file ...
  -m, --modify=acl        modify the current ACL(s) of file(s)
  -M, --modify-file=file  read ACL entries to modify from file
  -x, --remove=acl        remove entries from the ACL(s) of file(s)
  -X, --remove-file=file  read ACL entries to remove from file
  -b, --remove-all        remove all extended ACL entries
  -k, --remove-default    remove the default ACL
      --set=acl           set the ACL of file(s), replacing the current ACL
      --set-file=file     read ACL entries to set from file
      --mask              do recalculate the effective rights mask
  -n, --no-mask           don't recalculate the effective rights mask
  -d, --default           operations apply to the default ACL
  -R, --recursive         recurse into subdirectories
  -L, --logical           logical walk, follow symbolic links
  -P, --physical          physical walk, do not follow symbolic links
      --test              test mode (ACLs are not modified)
  -v, --version           print version and exit
  -h, --help              this help text\n";

const GETFACL_SPECS: [OptSpec<'static>; 16] = [
    OptSpec::flag("access", b'a'),
    OptSpec::flag("default", b'd'),
    OptSpec::flag("omit-header", b'c'),
    OptSpec::flag("all-effective", b'e'),
    OptSpec::flag("no-effective", b'E'),
    OptSpec::flag("skip-base", b's'),
    OptSpec::flag("recursive", b'R'),
    OptSpec::flag("logical", b'L'),
    OptSpec::flag("physical", b'P'),
    OptSpec::flag("tabular", b't'),
    OptSpec::flag("absolute-names", b'p'),
    OptSpec::flag("numeric", b'n'),
    OptSpec::long_flag("one-file-system", 256),
    OptSpec::short_flag(b'v'),
    OptSpec::short_flag(b'V'),
    OptSpec::short_flag(b'h'),
];

const SETFACL_SPECS: [OptSpec<'static>; 20] = [
    OptSpec::req("modify", b'm'),
    OptSpec::req("modify-file", b'M'),
    OptSpec::req("remove", b'x'),
    OptSpec::req("remove-file", b'X'),
    OptSpec::flag("remove-all", b'b'),
    OptSpec::flag("remove-default", b'k'),
    OptSpec::long_req("set", 256),
    OptSpec::long_req("set-file", 257),
    OptSpec::long_flag("mask", 258),
    OptSpec::flag("no-mask", b'n'),
    OptSpec::flag("default", b'd'),
    OptSpec::flag("recursive", b'R'),
    OptSpec::flag("logical", b'L'),
    OptSpec::flag("physical", b'P'),
    OptSpec::long_req("restore", 259),
    OptSpec::long_flag("test", 260),
    OptSpec::short_flag(b'v'),
    OptSpec::short_flag(b'V'),
    OptSpec::short_flag(b'h'),
    OptSpec::short_flag(b'?'),
];

struct IdTables {
    uid_to_name: BTreeMap<u32, String>,
    name_to_uid: BTreeMap<String, u32>,
    gid_to_name: BTreeMap<u32, String>,
    name_to_gid: BTreeMap<String, u32>,
}

fn load_colon_map(path: &[u8]) -> (BTreeMap<u32, String>, BTreeMap<String, u32>) {
    let (mut id_to_name, mut name_to_id) = (BTreeMap::new(), BTreeMap::new());
    if let Ok(data) = Sys::named_read(path) {
        for line in data.split(|&b| b == b'\n') {
            let mut it = line.split(|&b| b == b':');
            if let (Some(nm_b), Some(_), Some(id_b)) = (it.next(), it.next(), it.next())
                && let Ok(id) = core::str::from_utf8(id_b).unwrap_or("").parse::<u32>()
            {
                let nm = String::from_utf8_lossy(nm_b).into_owned();
                name_to_id.entry(nm.clone()).or_insert(id);
                id_to_name.entry(id).or_insert(nm);
            }
        }
    }
    (id_to_name, name_to_id)
}

fn load_id_tables() -> IdTables {
    let (uid_to_name, name_to_uid) = load_colon_map(b"/etc/passwd");
    let (gid_to_name, name_to_gid) = load_colon_map(b"/etc/group");
    IdTables { uid_to_name, name_to_uid, gid_to_name, name_to_gid }
}

impl IdTables {
    fn user_str(&self, uid: u32, numeric: bool) -> String {
        (!numeric).then(|| self.uid_to_name.get(&uid).cloned()).flatten().unwrap_or_else(|| format!("{uid}"))
    }
    fn group_str(&self, gid: u32, numeric: bool) -> String {
        (!numeric).then(|| self.gid_to_name.get(&gid).cloned()).flatten().unwrap_or_else(|| format!("{gid}"))
    }
    fn resolve_uid(&self, s: &str) -> Option<u32> {
        s.parse::<u32>().ok().or_else(|| self.name_to_uid.get(s).copied())
    }
    fn resolve_gid(&self, s: &str) -> Option<u32> {
        s.parse::<u32>().ok().or_else(|| self.name_to_gid.get(s).copied())
    }
}

pub(crate) fn strip_abs_display<'a>(
    prog: &[u8],
    mut disp: &'a [u8],
    abs_names: bool,
    warned_abs: &mut bool,
    sys: &mut Sys,
) -> &'a [u8] {
    if !abs_names && disp.starts_with(b"/") {
        if !*warned_abs {
            emit_stderr(sys, format!("{}: Removing leading '/' from absolute path names\n", String::from_utf8_lossy(prog)).as_bytes());
            *warned_abs = true;
        }
        while let Some(rest) = disp.strip_prefix(b"/") {
            disp = rest;
        }
    }
    disp
}

fn read_acls_for_path(
    sys: &Sys,
    path: &[u8],
    follow: bool,
) -> Result<(FileStat, Vec<PosixAclEntry>, Option<Vec<PosixAclEntry>>), i32> {
    let st = sys.attr_stat(path, follow)?;
    let access = match sys.xattr_get(path, XATTR_ACL_ACCESS, follow) {
        Ok(raw) => {
            let mut entries = decode_posix_acl_xattr(&raw).ok_or(22)?;
            sort_acl_entries(&mut entries);
            entries
        }
        Err(61 | 95) => minimal_acl_from_mode(st.st_mode),
        Err(e) => return Err(e),
    };
    let default = if (st.st_mode & 0o170000) == 0o040000 {
        match sys.xattr_get(path, XATTR_ACL_DEFAULT, follow) {
            Ok(raw) => {
                let mut entries = decode_posix_acl_xattr(&raw).ok_or(22)?;
                sort_acl_entries(&mut entries);
                Some(entries)
            }
            Err(61 | 95) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    Ok((st, access, default))
}

fn mask_of(entries: &[PosixAclEntry]) -> Option<u8> {
    entries.iter().find(|e| e.tag == ACL_MASK).map(|e| e.perm)
}

fn format_acl_standard(
    out: &mut String,
    entries: &[PosixAclEntry],
    prefix: &str,
    ids: &IdTables,
    numeric: bool,
    all_eff: bool,
    no_eff: bool,
) {
    let m = mask_of(entries);
    for e in entries {
        let p = PosixAclEntry::perm_string(e.perm);
        let p_str = core::str::from_utf8(&p).unwrap_or("---");
        let body = match e.tag {
            ACL_USER_OBJ => format!("user::{p_str}"),
            ACL_USER => format!("user:{}:{p_str}", ids.user_str(e.id, numeric)),
            ACL_GROUP_OBJ => format!("group::{p_str}"),
            ACL_GROUP => format!("group:{}:{p_str}", ids.group_str(e.id, numeric)),
            ACL_MASK => format!("mask::{p_str}"),
            ACL_OTHER => format!("other::{p_str}"),
            _ => continue,
        };
        out.push_str(prefix);
        out.push_str(&body);
        if !no_eff && let Some(mv) = m && matches!(e.tag, ACL_USER | ACL_GROUP_OBJ | ACL_GROUP) {
            let eff = acl_effective_perm(e.perm, mv);
            if all_eff || eff != e.perm {
                let ep = PosixAclEntry::perm_string(eff);
                out.push_str(&format!("\t#effective:{}", core::str::from_utf8(&ep).unwrap_or("---")));
            }
        }
        out.push('\n');
    }
}

fn tabular_perm_str(perm: u8, mask: Option<u8>, tag: u16) -> String {
    let mut s = PosixAclEntry::perm_string(perm);
    if let Some(mv) = mask && matches!(tag, ACL_USER | ACL_GROUP_OBJ | ACL_GROUP) {
        let eff = acl_effective_perm(perm, mv);
        for bit in 0..3 {
            let b = 4u8 >> bit;
            if (perm & b) != 0 && (eff & b) == 0 {
                s[bit] = s[bit].to_ascii_uppercase();
            }
        }
    }
    String::from_utf8_lossy(&s).into_owned()
}

fn format_short_acl(entries: &[PosixAclEntry], ids: &IdTables, numeric: bool) -> String {
    let mut parts = Vec::new();
    for e in entries {
        let p = PosixAclEntry::perm_string(e.perm);
        let ps = core::str::from_utf8(&p).unwrap_or("---");
        match e.tag {
            ACL_USER_OBJ => parts.push(format!("u::{ps}")),
            ACL_USER => parts.push(format!("u:{}:{ps}", ids.user_str(e.id, numeric))),
            ACL_GROUP_OBJ => parts.push(format!("g::{ps}")),
            ACL_GROUP => parts.push(format!("g:{}:{ps}", ids.group_str(e.id, numeric))),
            ACL_MASK => parts.push(format!("m::{ps}")),
            ACL_OTHER => parts.push(format!("o::{ps}")),
            _ => {}
        }
    }
    parts.join(",")
}

pub fn run_getfacl(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(prog, args, &GETFACL_SPECS, GetoptMode::Permute, is_posixly_correct(sys), current_locale(sys)) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 2;
        }
    };

    let (mut only_access, mut only_default, mut omit_header, mut all_eff, mut no_eff, mut skip_base) =
        (false, false, false, false, false, false);
    let (mut recursive, mut follow, mut walk_follow, mut tabular, mut numeric, mut abs_names, mut one_fs) =
        (false, true, false, false, false, false, false);

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, GETFACL_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"getfacl 2.4.0\n"),
            OptEvent::Option { val, .. } => match val {
                97 => only_access = true,
                100 => only_default = true,
                99 => omit_header = true,
                101 => all_eff = true,
                69 => no_eff = true,
                115 => skip_base = true,
                82 => recursive = true,
                76 => (follow, walk_follow) = (true, true),
                80 => (follow, walk_follow) = (false, false),
                116 => tabular = true,
                110 => numeric = true,
                112 => abs_names = true,
                256 => one_fs = true,
                118 | 86 => return emit_out(sys, prog, b"getfacl 2.4.0\n"),
                104 => return emit_out(sys, prog, GETFACL_HELP),
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        let p = String::from_utf8_lossy(prog);
        emit_stderr(sys, format!("Usage: {p} [-aceEsRLPtpndvh] file ...\nTry `{p} --help' for more information.\n").as_bytes());
        return 2;
    }

    let mut raw_operands: Vec<Vec<u8>> = Vec::new();
    for op in parsed.operands {
        if op == b"-" {
            let stdin_data = read_meta_stdin!(sys);
            for line in stdin_data.split(|&b| b == b'\n') {
                let t = line.strip_suffix(b"\r").unwrap_or(line);
                if !t.is_empty() {
                    raw_operands.push(t.to_vec());
                }
            }
        } else {
            raw_operands.push(op.to_vec());
        }
    }

    let ids = load_id_tables();
    let mut out = String::new();
    let (mut had_err, mut warned_abs) = (false, false);
    let eff_follow = if recursive { walk_follow } else { follow };

    pin_attrs!(sys, &raw_operands.iter().map(Vec::as_slice).collect::<Vec<_>>(), AttrOp::Read, recursive, eff_follow, walk_follow);
    for root in raw_operands {
        let root_dev = sys.attr_stat(&root, eff_follow).ok().map(|s| s.st_dev);
        let mut paths = Vec::new();
        had_err |= !attr_walk(sys, prog, &root, recursive, eff_follow, root_dev.filter(|_| one_fs), &mut paths);
        for p in paths {
            let disp = strip_abs_display(prog, &p, abs_names, &mut warned_abs, sys);
            let (st, access, default_opt) = match read_acls_for_path(sys, &p, eff_follow) {
                Ok(v) => v,
                Err(e) => {
                    had_err = true;
                    emit_path_errno(sys, prog, disp, e);
                    continue;
                }
            };
            let show_access = !only_default || only_access;
            let show_default = only_default || !only_access;
            if skip_base && is_minimal_acl(&access) && default_opt.as_ref().is_none_or(|d| d.is_empty()) {
                continue;
            }
            if only_default && !only_access && default_opt.as_ref().is_none_or(|d| d.is_empty()) {
                continue;
            }

            if !omit_header {
                out.push_str(&format!("# file: {}\n", String::from_utf8_lossy(&xquote_path(disp, b"\t\n\r"))));
                if !tabular {
                    out.push_str(&format!("# owner: {}\n# group: {}\n", ids.user_str(st.st_uid, numeric), ids.group_str(st.st_gid, numeric)));
                }
            }

            if tabular {
                let (amask, dmask) = (mask_of(&access), default_opt.as_deref().and_then(mask_of));
                let d_list = default_opt.as_deref().unwrap_or(&[]);
                let mut rows: Vec<(u16, String, Option<&PosixAclEntry>, Option<&PosixAclEntry>)> = Vec::new();
                let (mut ai, mut di) = (0usize, 0usize);
                let entry_key = |e: &PosixAclEntry| {
                    let ord = match e.tag {
                        ACL_USER_OBJ => 0u8,
                        ACL_USER => 1,
                        ACL_GROUP_OBJ => 2,
                        ACL_GROUP => 3,
                        ACL_MASK => 4,
                        ACL_OTHER => 5,
                        _ => 6,
                    };
                    (ord, e.id)
                };
                let entry_name = |e: &PosixAclEntry| match e.tag {
                    ACL_USER_OBJ => ids.user_str(st.st_uid, numeric),
                    ACL_USER => ids.user_str(e.id, numeric),
                    ACL_GROUP_OBJ => ids.group_str(st.st_gid, numeric),
                    ACL_GROUP => ids.group_str(e.id, numeric),
                    _ => String::new(),
                };
                while ai < access.len() || di < d_list.len() {
                    match (access.get(ai), d_list.get(di)) {
                        (Some(a), Some(d)) if entry_key(a) == entry_key(d) => {
                            rows.push((a.tag, entry_name(a), Some(a), Some(d)));
                            ai += 1;
                            di += 1;
                        }
                        (Some(a), None) => { rows.push((a.tag, entry_name(a), Some(a), None)); ai += 1; }
                        (Some(a), Some(d)) if entry_key(a) < entry_key(d) => { rows.push((a.tag, entry_name(a), Some(a), None)); ai += 1; }
                        (_, Some(d)) => { rows.push((d.tag, entry_name(d), None, Some(d))); di += 1; }
                        (None, None) => break,
                    }
                }
                let nw = rows.iter().map(|(_, nm, _, _)| nm.len()).max().unwrap_or(0).max(8);
                for (tag, nm, ae, de) in rows {
                    let tstr = match tag {
                        ACL_USER_OBJ => "USER",
                        ACL_USER => "user",
                        ACL_GROUP_OBJ => "GROUP",
                        ACL_GROUP => "group",
                        ACL_MASK => "mask",
                        ACL_OTHER => "other",
                        _ => "?",
                    };
                    let astr = ae.map_or_else(|| String::from("   "), |e| tabular_perm_str(e.perm, (!no_eff).then_some(amask).flatten(), e.tag));
                    let dstr = de.map_or_else(|| String::from("   "), |e| tabular_perm_str(e.perm, (!no_eff).then_some(dmask).flatten(), e.tag));
                    out.push_str(&format!("{tstr:<5}  {nm:<nw$}  {astr:<3}  {dstr:<3}\n"));
                }
            } else {
                if show_access {
                    format_acl_standard(&mut out, &access, "", &ids, numeric, all_eff, no_eff);
                }
                if show_default && let Some(ref d) = default_opt {
                    format_acl_standard(&mut out, d, "default:", &ids, numeric, all_eff, no_eff);
                }
            }
            out.push('\n');
        }
    }

    if !out.is_empty() && write_stdout_checked(sys, prog, out.as_bytes(), 1).is_err() {
        return 1;
    }
    i32::from(had_err)
}

#[derive(Clone, Debug)]
struct ParsedAclSpecItem {
    is_default: bool,
    tag: u16,
    id: u32,
    perm: Option<u8>,
    conditional_exec: bool,
}

impl ParsedAclSpecItem {
    fn permissions(&self, mode: u32) -> u8 {
        let p = self.perm.unwrap_or(0);
        if self.conditional_exec && mode & 0o170000 != 0o040000 && mode & 0o111 == 0 { p & !1 } else { p }
    }
}

fn parse_acl_spec_list(
    raw: &[u8],
    default_prefix: bool,
    need_perm: bool,
    ids: &IdTables,
) -> Result<Vec<ParsedAclSpecItem>, ()> {
    let s = core::str::from_utf8(raw).map_err(|_| ())?;
    let mut items = Vec::new();
    for part in s.split(|c| c == ',' || c == '\n') {
        let part = part.split('#').next().unwrap_or("").trim();
        if part.is_empty() {
            continue;
        }
        let fields: Vec<&str> = part.split(':').collect();
        let (is_default, rest) = if fields.first().is_some_and(|f| *f == "d" || *f == "default") {
            (true, &fields[1..])
        } else {
            (default_prefix, &fields[..])
        };
        let Some(&tag_s) = rest.first() else { return Err(()) };
        let empty_qualifier = rest.get(1).is_none_or(|x| x.is_empty());
        let tag = match tag_s {
            "u" | "user" => if empty_qualifier { ACL_USER_OBJ } else { ACL_USER },
            "g" | "group" => if empty_qualifier { ACL_GROUP_OBJ } else { ACL_GROUP },
            "m" | "mask" => ACL_MASK,
            "o" | "other" => ACL_OTHER,
            _ => return Err(()),
        };
        let id = match tag {
            ACL_USER => ids.resolve_uid(rest.get(1).copied().ok_or(())?).ok_or(())?,
            ACL_GROUP => ids.resolve_gid(rest.get(1).copied().ok_or(())?).ok_or(())?,
            _ if rest.len() >= 2 && !rest[1].is_empty() && (rest.len() > 2 || !need_perm) => return Err(()),
            _ => ACL_UNDEFINED_ID,
        };
        let (mut conditional_exec, mut perm) = (false, None);
        if need_perm {
            let p_str = match rest.len() {
                2 => rest[1],
                3 => rest[2],
                _ => return Err(()),
            };
            conditional_exec = p_str.contains('X') && !p_str.contains('x');
            perm = Some(PosixAclEntry::parse_perm(p_str.as_bytes()).ok_or(())?);
        }
        items.push(ParsedAclSpecItem { is_default, conditional_exec, tag, id, perm });
    }
    Ok(items)
}

fn upsert_entry(entries: &mut Vec<PosixAclEntry>, entry: PosixAclEntry) {
    if let Some(ex) = entries.iter_mut().find(|e| e.tag == entry.tag && e.id == entry.id) {
        ex.perm = entry.perm;
    } else {
        entries.push(entry);
    }
}

fn finalize_acl_entries(
    entries: &mut Vec<PosixAclEntry>,
    base: &[PosixAclEntry],
    force_mask: Option<bool>,
    explicit_mask: bool,
) {
    for req_tag in [ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_OTHER] {
        if !entries.iter().any(|e| e.tag == req_tag)
            && let Some(b) = base.iter().find(|e| e.tag == req_tag)
        {
            entries.push(*b);
        }
    }
    sort_acl_entries(entries);
    let has_named = has_named_acl_entries(entries);
    if has_named && !entries.iter().any(|e| e.tag == ACL_MASK) {
        let gperm = entries.iter().find(|e| e.tag == ACL_GROUP_OBJ).map_or(0, |e| e.perm);
        upsert_entry(entries, PosixAclEntry { tag: ACL_MASK, perm: gperm, id: ACL_UNDEFINED_ID });
    }
    let has_mask_now = entries.iter().any(|e| e.tag == ACL_MASK);
    let should_recalc = match force_mask {
        Some(true) => has_mask_now || has_named,
        Some(false) => false,
        None => !explicit_mask && (has_mask_now || has_named),
    };
    if should_recalc {
        let mval = compute_acl_mask(entries);
        upsert_entry(entries, PosixAclEntry { tag: ACL_MASK, perm: mval, id: ACL_UNDEFINED_ID });
    }
    sort_acl_entries(entries);
}

fn remove_xattr_ign(sys: &mut Sys, path: &[u8], name: &[u8], follow: bool) -> Result<(), i32> {
    match sys.xattr_remove(path, name, follow) {
        Ok(()) | Err(61 | 95) => Ok(()),
        Err(e) => Err(e),
    }
}

fn write_acls_for_path(
    sys: &mut Sys,
    path: &[u8],
    orig_mode: u32,
    follow: bool,
    access: Option<&[PosixAclEntry]>,
    default_acl: Option<&[PosixAclEntry]>,
    remove_default: bool,
) -> Result<(), i32> {
    if let Some(acc) = access {
        let mut sorted = acc.to_vec();
        sort_acl_entries(&mut sorted);
        if is_minimal_acl(&sorted) {
            remove_xattr_ign(sys, path, XATTR_ACL_ACCESS, follow)?;
            sys.change_mode(path, mode_with_acl(orig_mode, &sorted) & 0o7777, follow)?;
        } else {
            sys.xattr_set(path, XATTR_ACL_ACCESS, &encode_posix_acl_xattr(&sorted), 0, follow)?;
        }
    }
    if remove_default {
        remove_xattr_ign(sys, path, XATTR_ACL_DEFAULT, follow)?;
    } else if let Some(def) = default_acl {
        if def.is_empty() {
            remove_xattr_ign(sys, path, XATTR_ACL_DEFAULT, follow)?;
        } else {
            sys.xattr_set(path, XATTR_ACL_DEFAULT, &encode_posix_acl_xattr(def), 0, follow)?;
        }
    }
    Ok(())
}

#[derive(Clone)]
enum SetfaclOp {
    Modify(Vec<ParsedAclSpecItem>),
    Remove(Vec<ParsedAclSpecItem>),
    Set(Vec<ParsedAclSpecItem>),
    RemoveAll,
    RemoveDefault,
}

pub fn run_setfacl(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(prog, args, &SETFACL_SPECS, GetoptMode::Permute, is_posixly_correct(sys), current_locale(sys)) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 2;
        }
    };

    let mut force_mask: Option<bool> = None;
    let (mut default_flag, mut recursive, mut follow, mut walk_follow, mut test_mode) =
        (false, false, true, false, false);
    let mut restore_file: Option<Vec<u8>> = None;
    let mut raw_ops: Vec<(i32, Vec<u8>)> = Vec::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, SETFACL_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"setfacl 2.4.0\n"),
            OptEvent::Option { val, arg } => match val {
                109 | 77 | 120 | 88 | 256 | 257 => raw_ops.push((val, arg.unwrap_or(b"").to_vec())),
                98 | 107 => raw_ops.push((val, Vec::new())),
                258 => force_mask = Some(true),
                110 => force_mask = Some(false),
                100 => default_flag = true,
                82 => recursive = true,
                76 => (follow, walk_follow) = (true, true),
                80 => (follow, walk_follow) = (false, false),
                259 => restore_file = Some(arg.unwrap_or(b"").to_vec()),
                260 => test_mode = true,
                118 | 86 => return emit_out(sys, prog, b"setfacl 2.4.0\n"),
                104 => return emit_out(sys, prog, SETFACL_HELP),
                _ => {}
            },
        }
    }

    if restore_file.is_some() {
        emit_stderr(sys, b"setfacl: restore requires a confined manifest target\n");
        return 1;
    }
    if raw_ops.is_empty() || parsed.operands.is_empty() {
        let p = String::from_utf8_lossy(prog);
        emit_stderr(sys, format!("Usage: {p} [-bkndRLP] {{ -m|-M|-x|-X ... }} file ...\nTry `{p} --help' for more information.\n").as_bytes());
        return 2;
    }

    let ids = load_id_tables();
    let mut ops: Vec<SetfaclOp> = Vec::new();
    for (kind, payload) in raw_ops {
        let wrap = |k: i32, items: Vec<ParsedAclSpecItem>| match k {
            109 | 77 => SetfaclOp::Modify(items),
            120 | 88 => SetfaclOp::Remove(items),
            _ => SetfaclOp::Set(items),
        };
        match kind {
            98 => ops.push(SetfaclOp::RemoveAll),
            107 => ops.push(SetfaclOp::RemoveDefault),
            109 | 120 | 256 => {
                let Ok(items) = parse_acl_spec_list(&payload, default_flag, kind != 120, &ids) else {
                    emit_stderr(sys, format!("{}: Option -{}: Invalid argument near character 1\n", String::from_utf8_lossy(prog), (kind as u8) as char).as_bytes());
                    return 2;
                };
                ops.push(wrap(kind, items));
            }
            77 | 88 | 257 => {
                let data = if payload == b"-" {
                    read_meta_stdin!(sys)
                } else {
                    match Sys::named_read(&payload) {
                        Ok(d) => d,
                        Err(e) => {
                            emit_path_errno(sys, prog, &payload, e);
                            return 2;
                        }
                    }
                };
                let Ok(items) = parse_acl_spec_list(&data, default_flag, kind != 88, &ids) else {
                    emit_stderr(sys, b"setfacl: Invalid ACL specification in file\n");
                    return 2;
                };
                ops.push(wrap(kind, items));
            }
            _ => {}
        }
    }

    let mut had_err = false;
    let mut test_out = String::new();
    let eff_follow = if recursive { walk_follow } else { follow };
    pin_attrs!(sys, &parsed.operands, if test_mode { AttrOp::Read } else { AttrOp::Acl }, recursive, eff_follow, walk_follow);
    for root in parsed.operands {
        let mut paths = Vec::new();
        had_err |= !attr_walk(sys, prog, root, recursive, eff_follow, None, &mut paths);
        for p in paths {
            let (st, orig_acc, orig_def) = match read_acls_for_path(sys, &p, eff_follow) {
                Ok(v) => v,
                Err(e) => {
                    had_err = true;
                    emit_path_errno(sys, prog, &p, e);
                    continue;
                }
            };
            let (mut cur_acc, mut cur_def) = (orig_acc.clone(), orig_def.clone());
            let (mut acc_changed, mut def_changed, mut explicit_mask_acc, mut explicit_mask_def, mut remove_def_flag) =
                (false, false, false, false, false);

            for op in &ops {
                match op {
                    SetfaclOp::RemoveAll => {
                        cur_acc.retain(|e| matches!(e.tag, ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER));
                        acc_changed = true;
                        if cur_def.is_some() {
                            cur_def = Some(Vec::new());
                            def_changed = true;
                            remove_def_flag = true;
                        }
                    }
                    SetfaclOp::RemoveDefault => {
                        if cur_def.is_some() {
                            cur_def = Some(Vec::new());
                            def_changed = true;
                        }
                        remove_def_flag = true;
                    }
                    SetfaclOp::Modify(items) => {
                        for it in items {
                            let entry = PosixAclEntry { tag: it.tag, perm: it.permissions(st.st_mode), id: it.id };
                            if it.is_default {
                                if (st.st_mode & 0o170000) != 0o040000 {
                                    had_err = true;
                                    emit_stderr(sys, format!("{}: {}: Only directories can have default ACLs\n", String::from_utf8_lossy(prog), String::from_utf8_lossy(&p)).as_bytes());
                                    continue;
                                }
                                explicit_mask_def |= it.tag == ACL_MASK;
                                upsert_entry(cur_def.get_or_insert_with(Vec::new), entry);
                                def_changed = true;
                                remove_def_flag = false;
                            } else {
                                explicit_mask_acc |= it.tag == ACL_MASK;
                                upsert_entry(&mut cur_acc, entry);
                                acc_changed = true;
                            }
                        }
                    }
                    SetfaclOp::Remove(items) => {
                        for it in items {
                            if it.is_default {
                                if let Some(ref mut dvec) = cur_def {
                                    dvec.retain(|e| !(e.tag == it.tag && e.id == it.id));
                                    def_changed = true;
                                }
                            } else {
                                cur_acc.retain(|e| !(e.tag == it.tag && e.id == it.id));
                                acc_changed = true;
                            }
                        }
                    }
                    SetfaclOp::Set(items) => {
                        let (mut new_acc, mut new_def) = (Vec::new(), Vec::new());
                        for it in items {
                            let entry = PosixAclEntry { tag: it.tag, perm: it.permissions(st.st_mode), id: it.id };
                            if it.is_default { new_def.push(entry); } else { new_acc.push(entry); }
                        }
                        if !new_acc.is_empty() {
                            cur_acc = new_acc;
                            acc_changed = true;
                        }
                        if !new_def.is_empty() {
                            cur_def = Some(new_def);
                            def_changed = true;
                            remove_def_flag = false;
                        }
                    }
                }
            }

            if acc_changed {
                finalize_acl_entries(&mut cur_acc, &orig_acc, force_mask, explicit_mask_acc);
            }
            if def_changed && let Some(ref mut dvec) = cur_def && !dvec.is_empty() {
                finalize_acl_entries(dvec, &cur_acc, force_mask, explicit_mask_def);
            }

            if test_mode {
                let acc_s = if acc_changed { format_short_acl(&cur_acc, &ids, false) } else { String::from("*") };
                let def_s = if remove_def_flag {
                    String::new()
                } else if def_changed {
                    cur_def.as_deref().map_or(String::from("*"), |d| format_short_acl(d, &ids, false))
                } else {
                    String::from("*")
                };
                test_out.push_str(&format!("{}: {acc_s},{def_s}\n", String::from_utf8_lossy(&p)));
            } else if (acc_changed || def_changed || remove_def_flag)
                && let Err(e) = write_acls_for_path(
                    sys,
                    &p,
                    st.st_mode,
                    eff_follow,
                    acc_changed.then_some(cur_acc.as_slice()),
                    def_changed.then_some(cur_def.as_deref()).flatten(),
                    remove_def_flag,
                )
            {
                had_err = true;
                emit_path_errno(sys, prog, &p, e);
            }
        }
    }

    if test_mode && !test_out.is_empty() && write_stdout_checked(sys, prog, test_out.as_bytes(), 1).is_err() {
        return 1;
    }
    i32::from(had_err)
}

pub fn run_chacl(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let prog = short_program_name(program_name);
    let (mut opt_b, mut opt_d, mut opt_cap_r, mut opt_cap_d, mut opt_cap_b, mut opt_l, mut opt_r) =
        (false, false, false, false, false, false, false);
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut stop_opts = false;

    for &arg in args {
        if !stop_opts && arg == b"--" {
            stop_opts = true;
            continue;
        }
        if !stop_opts && arg.starts_with(b"-") && arg.len() > 1 {
            for &ch in &arg[1..] {
                match ch {
                    b'b' => opt_b = true,
                    b'd' => opt_d = true,
                    b'R' => opt_cap_r = true,
                    b'D' => opt_cap_d = true,
                    b'B' => opt_cap_b = true,
                    b'l' => opt_l = true,
                    b'r' => opt_r = true,
                    _ => {
                        let msg = format!(
                            "{}: invalid option -- '{}'\nUsage:\n\tchacl acl pathname...\n\tchacl -b acl dacl pathname...\n\tchacl -d dacl pathname...\n\tchacl -R pathname...\n\tchacl -D pathname...\n\tchacl -B pathname...\n\tchacl -l pathname...\t[not IRIX compatible]\n\tchacl -r pathname...\t[not IRIX compatible]\n",
                            String::from_utf8_lossy(prog),
                            ch as char
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                }
            }
        } else {
            operands.push(arg);
        }
    }

    let ids = load_id_tables();
    let mut had_err = false;

    if opt_l {
        pin_attrs!(sys, &operands, AttrOp::Read, opt_r, true, true);
        let mut out = String::new();
        for root in operands {
            let mut paths = Vec::new();
            had_err |= !attr_walk(sys, prog, root, opt_r, true, None, &mut paths);
            for p in paths {
                match read_acls_for_path(sys, &p, true) {
                    Ok((_, acc, def)) => {
                        let a_s = format_short_acl(&acc, &ids, false);
                        if let Some(d) = def.filter(|v| !v.is_empty()) {
                            out.push_str(&format!("{} [{a_s}/{}]\n", String::from_utf8_lossy(&p), format_short_acl(&d, &ids, false)));
                        } else {
                            out.push_str(&format!("{} [{a_s}]\n", String::from_utf8_lossy(&p)));
                        }
                    }
                    Err(e) => {
                        had_err = true;
                        emit_path_errno(sys, prog, &p, e);
                    }
                }
            }
        }
        if !out.is_empty() && write_stdout_checked(sys, prog, out.as_bytes(), 1).is_err() {
            return 1;
        }
        return i32::from(had_err);
    }

    if opt_cap_r || opt_cap_d || opt_cap_b {
        pin_attrs!(sys, &operands, AttrOp::Acl, opt_r, true, true);
        for root in operands {
            let mut paths = Vec::new();
            had_err |= !attr_walk(sys, prog, root, opt_r, true, None, &mut paths);
            for p in paths {
                let Ok((st, orig_acc, _)) = read_acls_for_path(sys, &p, true) else {
                    had_err = true;
                    continue;
                };
                let acc_slice = (opt_cap_r || opt_cap_b).then(|| {
                    let mut trimmed: Vec<PosixAclEntry> = orig_acc
                        .into_iter()
                        .filter(|e| matches!(e.tag, ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER))
                        .collect();
                    sort_acl_entries(&mut trimmed);
                    trimmed
                });
                if let Err(e) = write_acls_for_path(sys, &p, st.st_mode, true, acc_slice.as_deref(), None, opt_cap_d || opt_cap_b) {
                    had_err = true;
                    emit_path_errno(sys, prog, &p, e);
                }
            }
        }
        return i32::from(had_err);
    }

    if operands.len() < if opt_b { 3 } else { 2 } {
        emit_stderr(sys, b"chacl: missing argument\n");
        return 1;
    }

    let parse_one = |spec: &[u8], sys: &mut Sys| -> Result<Vec<PosixAclEntry>, i32> {
        let fail = |sys: &mut Sys| {
            emit_stderr(sys, format!("{}: {} - Invalid argument\n", String::from_utf8_lossy(prog), String::from_utf8_lossy(spec)).as_bytes());
            1
        };
        let Ok(items) = parse_acl_spec_list(spec, false, true, &ids) else { return Err(fail(sys)) };
        if items.is_empty() {
            return Err(fail(sys));
        }
        let mut entries: Vec<PosixAclEntry> = items
            .into_iter()
            .map(|it| PosixAclEntry { tag: it.tag, perm: it.perm.unwrap_or(0), id: it.id })
            .collect();
        sort_acl_entries(&mut entries);
        let ok_base = [ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_OTHER].into_iter().all(|t| entries.iter().any(|e| e.tag == t));
        if !ok_base || (has_named_acl_entries(&entries) && !entries.iter().any(|e| e.tag == ACL_MASK)) {
            return Err(fail(sys));
        }
        Ok(entries)
    };

    let (acc_new, def_new, files) = if opt_b {
        let acc = match parse_one(operands[0], sys) { Ok(v) => v, Err(rc) => return rc };
        let def = match parse_one(operands[1], sys) { Ok(v) => v, Err(rc) => return rc };
        (Some(acc), Some(def), &operands[2..])
    } else if opt_d {
        let def = match parse_one(operands[0], sys) { Ok(v) => v, Err(rc) => return rc };
        (None, Some(def), &operands[1..])
    } else {
        let acc = match parse_one(operands[0], sys) { Ok(v) => v, Err(rc) => return rc };
        (Some(acc), None, &operands[1..])
    };

    pin_attrs!(sys, files, AttrOp::Acl, opt_r, true, true);
    for root in files {
        let mut paths = Vec::new();
        had_err |= !attr_walk(sys, prog, root, opt_r, true, None, &mut paths);
        for p in paths {
            let Ok(st) = sys.attr_stat(&p, true) else {
                had_err = true;
                continue;
            };
            if let Err(e) = write_acls_for_path(sys, &p, st.st_mode, true, acc_new.as_deref(), def_new.as_deref(), false) {
                had_err = true;
                emit_path_errno(sys, prog, &p, e);
            }
        }
    }
    i32::from(had_err)
}
