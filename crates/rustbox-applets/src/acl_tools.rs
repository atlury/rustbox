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
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::{FileStat, Sys};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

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
       setfacl [-P] --restore=file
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
      --restore=file      restore ACLs (inverse of `getfacl -R')
      --test              test mode (ACLs are not modified)
  -v, --version           print version and exit
  -h, --help              this help text\n";

const GETFACL_SPECS: [OptSpec<'static>; 16] = [
    OptSpec { long: "access", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "default", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "omit-header", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "all-effective", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "no-effective", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "skip-base", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "recursive", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "logical", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "physical", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "tabular", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "absolute-names", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "numeric", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "one-file-system", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

const SETFACL_SPECS: [OptSpec<'static>; 20] = [
    OptSpec { long: "modify", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
    OptSpec { long: "modify-file", short: Some(b'M'), arg_kind: OptArgKind::Required, val: b'M' as i32 },
    OptSpec { long: "remove", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    OptSpec { long: "remove-file", short: Some(b'X'), arg_kind: OptArgKind::Required, val: b'X' as i32 },
    OptSpec { long: "remove-all", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "remove-default", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "set", short: None, arg_kind: OptArgKind::Required, val: 256 },
    OptSpec { long: "set-file", short: None, arg_kind: OptArgKind::Required, val: 257 },
    OptSpec { long: "mask", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "no-mask", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "default", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "recursive", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "logical", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "physical", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "restore", short: None, arg_kind: OptArgKind::Required, val: 259 },
    OptSpec { long: "test", short: None, arg_kind: OptArgKind::None, val: 260 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'?'), arg_kind: OptArgKind::None, val: b'?' as i32 },
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn emit_path_errno(sys: &mut dyn Sys, prog: &[u8], path: &[u8], errno: i32) {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(path);
    msg.extend_from_slice(b": ");
    append_strerror(&mut msg, errno);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
}

struct IdTables {
    uid_to_name: BTreeMap<u32, String>,
    name_to_uid: BTreeMap<String, u32>,
    gid_to_name: BTreeMap<u32, String>,
    name_to_gid: BTreeMap<String, u32>,
}

fn load_id_tables(sys: &dyn Sys) -> IdTables {
    let mut uid_to_name = BTreeMap::new();
    let mut name_to_uid = BTreeMap::new();
    let mut gid_to_name = BTreeMap::new();
    let mut name_to_gid = BTreeMap::new();

    if let Ok(data) = sys.read_file(b"/etc/passwd") {
        for line in data.split(|&b| b == b'\n') {
            let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
            if f.len() >= 3 {
                if let Ok(uid) = core::str::from_utf8(f[2]).unwrap_or("").parse::<u32>() {
                    let nm = String::from_utf8_lossy(f[0]).into_owned();
                    name_to_uid.entry(nm.clone()).or_insert(uid);
                    uid_to_name.entry(uid).or_insert(nm);
                }
            }
        }
    }
    if let Ok(data) = sys.read_file(b"/etc/group") {
        for line in data.split(|&b| b == b'\n') {
            let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
            if f.len() >= 3 {
                if let Ok(gid) = core::str::from_utf8(f[2]).unwrap_or("").parse::<u32>() {
                    let nm = String::from_utf8_lossy(f[0]).into_owned();
                    name_to_gid.entry(nm.clone()).or_insert(gid);
                    gid_to_name.entry(gid).or_insert(nm);
                }
            }
        }
    }

    IdTables {
        uid_to_name,
        name_to_uid,
        gid_to_name,
        name_to_gid,
    }
}

impl IdTables {
    fn user_str(&self, uid: u32, numeric: bool) -> String {
        if !numeric {
            if let Some(n) = self.uid_to_name.get(&uid) {
                return n.clone();
            }
        }
        format!("{uid}")
    }

    fn group_str(&self, gid: u32, numeric: bool) -> String {
        if !numeric {
            if let Some(n) = self.gid_to_name.get(&gid) {
                return n.clone();
            }
        }
        format!("{gid}")
    }

    fn resolve_uid(&self, s: &str) -> Option<u32> {
        if let Ok(v) = s.parse::<u32>() {
            Some(v)
        } else {
            self.name_to_uid.get(s).copied()
        }
    }

    fn resolve_gid(&self, s: &str) -> Option<u32> {
        if let Ok(v) = s.parse::<u32>() {
            Some(v)
        } else {
            self.name_to_gid.get(s).copied()
        }
    }
}

fn read_stdin_all(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sys.read_stdin(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn read_acls_for_path(
    sys: &dyn Sys,
    path: &[u8],
    follow: bool,
) -> Result<(FileStat, Vec<PosixAclEntry>, Option<Vec<PosixAclEntry>>), i32> {
    let st = sys.stat(path, follow)?;
    let access = match sys.xattr_get(path, XATTR_ACL_ACCESS, follow) {
        Ok(raw) => match decode_posix_acl_xattr(&raw) {
            Some(mut entries) => {
                sort_acl_entries(&mut entries);
                entries
            }
            None => minimal_acl_from_mode(st.mode),
        },
        Err(_) => minimal_acl_from_mode(st.mode),
    };
    let default = if (st.mode & 0o170000) == 0o040000 {
        match sys.xattr_get(path, XATTR_ACL_DEFAULT, follow) {
            Ok(raw) => decode_posix_acl_xattr(&raw).map(|mut e| {
                sort_acl_entries(&mut e);
                e
            }),
            Err(_) => None,
        }
    } else {
        None
    };
    Ok((st, access, default))
}

fn collect_acl_walk(
    sys: &dyn Sys,
    path: &[u8],
    recursive: bool,
    follow: bool,
    one_fs: bool,
    root_dev: Option<u64>,
    out: &mut Vec<Vec<u8>>,
) {
    let Ok(st) = sys.stat(path, follow) else {
        out.push(path.to_vec());
        return;
    };
    if one_fs && root_dev.is_some_and(|d| d != st.dev) {
        return;
    }
    out.push(path.to_vec());
    if recursive && (st.mode & 0o170000) == 0o040000 {
        if let Ok(mut entries) = sys.read_dir(path) {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                let mut child = Vec::with_capacity(path.len() + 1 + name.len());
                child.extend_from_slice(path);
                if !path.ends_with(b"/") {
                    child.push(b'/');
                }
                child.extend_from_slice(&name);
                collect_acl_walk(
                    sys,
                    &child,
                    true,
                    follow,
                    one_fs,
                    root_dev.or(Some(st.dev)),
                    out,
                );
            }
        }
    }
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
        let mut line = String::from(prefix);
        match e.tag {
            ACL_USER_OBJ => line.push_str(&format!("user::{p_str}")),
            ACL_USER => {
                let u = ids.user_str(e.id, numeric);
                line.push_str(&format!("user:{u}:{p_str}"));
            }
            ACL_GROUP_OBJ => line.push_str(&format!("group::{p_str}")),
            ACL_GROUP => {
                let g = ids.group_str(e.id, numeric);
                line.push_str(&format!("group:{g}:{p_str}"));
            }
            ACL_MASK => line.push_str(&format!("mask::{p_str}")),
            ACL_OTHER => line.push_str(&format!("other::{p_str}")),
            _ => continue,
        }
        if !no_eff {
            if let Some(mv) = m {
                if matches!(e.tag, ACL_USER | ACL_GROUP_OBJ | ACL_GROUP) {
                    let eff = acl_effective_perm(e.perm, mv);
                    if all_eff || eff != e.perm {
                        let ep = PosixAclEntry::perm_string(eff);
                        let ep_str = core::str::from_utf8(&ep).unwrap_or("---");
                        line.push_str(&format!("\t#effective:{ep_str}"));
                    }
                }
            }
        }
        out.push_str(&line);
        out.push('\n');
    }
}

fn tabular_perm_str(perm: u8, mask: Option<u8>, tag: u16) -> String {
    let raw = PosixAclEntry::perm_string(perm);
    let mut s = [raw[0], raw[1], raw[2]];
    if let Some(mv) = mask {
        if matches!(tag, ACL_USER | ACL_GROUP_OBJ | ACL_GROUP) {
            let eff = acl_effective_perm(perm, mv);
            for bit in 0..3 {
                let b = 4u8 >> bit;
                if (perm & b) != 0 && (eff & b) == 0 {
                    s[bit] = s[bit].to_ascii_uppercase();
                }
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

pub fn run_getfacl(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &GETFACL_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 2;
        }
    };

    let mut only_access = false;
    let mut only_default = false;
    let mut omit_header = false;
    let mut all_eff = false;
    let mut no_eff = false;
    let mut skip_base = false;
    let mut recursive = false;
    let mut follow = true;
    let mut walk_follow = false;
    let mut tabular = false;
    let mut numeric = false;
    let mut abs_names = false;
    let mut one_fs = false;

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
                76 => {
                    follow = true;
                    walk_follow = true;
                }
                80 => {
                    follow = false;
                    walk_follow = false;
                }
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
        let msg = format!(
            "Usage: {} [-aceEsRLPtpndvh] file ...\nTry `{} --help' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog)
        );
        emit_stderr(sys, msg.as_bytes());
        return 2;
    }

    let mut raw_operands: Vec<Vec<u8>> = Vec::new();
    for op in parsed.operands {
        if op == b"-" {
            let stdin_data = read_stdin_all(sys);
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

    let ids = load_id_tables(sys);
    let mut out = String::new();
    let mut had_err = false;
    let mut warned_abs = false;

    for root in raw_operands {
        let eff_follow = if recursive { walk_follow } else { follow };
        let root_dev = sys.stat(&root, eff_follow).ok().map(|s| s.dev);
        let mut paths = Vec::new();
        collect_acl_walk(sys, &root, recursive, eff_follow, one_fs, root_dev, &mut paths);
        for p in paths {
            let mut disp: &[u8] = &p;
            if !abs_names && disp.starts_with(b"/") {
                if !warned_abs {
                    let msg = format!(
                        "{}: Removing leading '/' from absolute path names\n",
                        String::from_utf8_lossy(prog)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    warned_abs = true;
                }
                while let Some(rest) = disp.strip_prefix(b"/") {
                    disp = rest;
                }
            }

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
            let is_base = is_minimal_acl(&access) && default_opt.as_ref().is_none_or(|d| d.is_empty());
            if skip_base && is_base {
                continue;
            }
            if only_default && !only_access && default_opt.as_ref().is_none_or(|d| d.is_empty()) {
                continue;
            }

            if !omit_header {
                let qdisp = xquote_path(disp, b"\t\n\r");
                out.push_str(&format!("# file: {}\n", String::from_utf8_lossy(&qdisp)));
                if !tabular {
                    out.push_str(&format!(
                        "# owner: {}\n# group: {}\n",
                        ids.user_str(st.uid, numeric),
                        ids.group_str(st.gid, numeric)
                    ));
                }
            }

            if tabular {
                let amask = mask_of(&access);
                let dmask = default_opt.as_deref().and_then(mask_of);
                let d_list = default_opt.as_deref().unwrap_or(&[]);
                let mut rows: Vec<(u16, String, Option<&PosixAclEntry>, Option<&PosixAclEntry>)> =
                    Vec::new();
                let mut ai = 0usize;
                let mut di = 0usize;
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
                let entry_name = |e: &PosixAclEntry| -> String {
                    match e.tag {
                        ACL_USER_OBJ => ids.user_str(st.uid, numeric),
                        ACL_USER => ids.user_str(e.id, numeric),
                        ACL_GROUP_OBJ => ids.group_str(st.gid, numeric),
                        ACL_GROUP => ids.group_str(e.id, numeric),
                        _ => String::new(),
                    }
                };
                while ai < access.len() || di < d_list.len() {
                    let take_a = match (access.get(ai), d_list.get(di)) {
                        (Some(a), Some(d)) => entry_key(a) <= entry_key(d),
                        (Some(_), None) => true,
                        (None, Some(_)) => false,
                        (None, None) => break,
                    };
                    let same = matches!(
                        (access.get(ai), d_list.get(di)),
                        (Some(a), Some(d)) if entry_key(a) == entry_key(d)
                    );
                    if same {
                        let a = &access[ai];
                        let d = &d_list[di];
                        rows.push((a.tag, entry_name(a), Some(a), Some(d)));
                        ai += 1;
                        di += 1;
                    } else if take_a {
                        let a = &access[ai];
                        rows.push((a.tag, entry_name(a), Some(a), None));
                        ai += 1;
                    } else {
                        let d = &d_list[di];
                        rows.push((d.tag, entry_name(d), None, Some(d)));
                        di += 1;
                    }
                }
                let nw = rows
                    .iter()
                    .map(|(_, nm, _, _)| nm.len())
                    .max()
                    .unwrap_or(0)
                    .max(8);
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
                    let astr = ae.map_or_else(
                        || String::from("   "),
                        |e| tabular_perm_str(e.perm, if no_eff { None } else { amask }, e.tag),
                    );
                    let dstr = de.map_or_else(
                        || String::from("   "),
                        |e| tabular_perm_str(e.perm, if no_eff { None } else { dmask }, e.tag),
                    );
                    out.push_str(&format!("{tstr:<5}  {nm:<nw$}  {astr:<3}  {dstr:<3}\n"));
                }
            } else {
                if show_access {
                    format_acl_standard(&mut out, &access, "", &ids, numeric, all_eff, no_eff);
                }
                if show_default {
                    if let Some(ref d) = default_opt {
                        format_acl_standard(&mut out, d, "default:", &ids, numeric, all_eff, no_eff);
                    }
                }
            }
            out.push('\n');
        }
    }

    if !out.is_empty() && write_stdout_checked(sys, prog, out.as_bytes(), 1).is_err() {
        return 1;
    }
    if had_err { 1 } else { 0 }
}

#[derive(Clone, Debug)]
struct ParsedAclSpecItem {
    is_default: bool,
    tag: u16,
    id: u32,
    perm: Option<u8>,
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
        if rest.is_empty() {
            return Err(());
        }
        let tag_s = rest[0];
        let tag = match tag_s {
            "u" | "user" => {
                if rest.get(1).is_none_or(|x| x.is_empty()) {
                    ACL_USER_OBJ
                } else {
                    ACL_USER
                }
            }
            "g" | "group" => {
                if rest.get(1).is_none_or(|x| x.is_empty()) {
                    ACL_GROUP_OBJ
                } else {
                    ACL_GROUP
                }
            }
            "m" | "mask" => ACL_MASK,
            "o" | "other" => ACL_OTHER,
            _ => return Err(()),
        };
        let id = match tag {
            ACL_USER => ids.resolve_uid(rest.get(1).copied().ok_or(())?).ok_or(())?,
            ACL_GROUP => ids.resolve_gid(rest.get(1).copied().ok_or(())?).ok_or(())?,
            _ => {
                if rest.len() >= 2 && !rest[1].is_empty() && (rest.len() > 2 || !need_perm) {
                    return Err(());
                }
                ACL_UNDEFINED_ID
            }
        };
        let perm = if need_perm {
            let p_str = match rest.len() {
                2 => rest[1],
                3 => rest[2],
                _ => return Err(()),
            };
            Some(PosixAclEntry::parse_perm(p_str.as_bytes()).ok_or(())?)
        } else {
            None
        };
        items.push(ParsedAclSpecItem {
            is_default,
            tag,
            id,
            perm,
        });
    }
    Ok(items)
}

fn upsert_entry(entries: &mut Vec<PosixAclEntry>, entry: PosixAclEntry) {
    if let Some(ex) = entries
        .iter_mut()
        .find(|e| e.tag == entry.tag && e.id == entry.id)
    {
        ex.perm = entry.perm;
    } else {
        entries.push(entry);
    }
}

fn write_acls_for_path(
    sys: &mut dyn Sys,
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
            match sys.xattr_remove(path, XATTR_ACL_ACCESS, follow) {
                Ok(()) | Err(61) | Err(95) => {}
                Err(e) => return Err(e),
            }
            let new_mode = mode_with_acl(orig_mode, &sorted) & 0o7777;
            if follow {
                sys.chmod_path(path, new_mode)?;
            } else {
                let _ = sys.lchmod(path, new_mode);
            }
        } else {
            let encoded = encode_posix_acl_xattr(&sorted);
            sys.xattr_set(path, XATTR_ACL_ACCESS, &encoded, 0, follow)?;
            let new_mode = mode_with_acl(orig_mode, &sorted) & 0o7777;
            if follow {
                let _ = sys.chmod_path(path, new_mode);
            }
        }
    }
    if remove_default {
        match sys.xattr_remove(path, XATTR_ACL_DEFAULT, follow) {
            Ok(()) | Err(61) | Err(95) => {}
            Err(e) => return Err(e),
        }
    } else if let Some(def) = default_acl {
        if def.is_empty() {
            match sys.xattr_remove(path, XATTR_ACL_DEFAULT, follow) {
                Ok(()) | Err(61) | Err(95) => {}
                Err(e) => return Err(e),
            }
        } else {
            let encoded = encode_posix_acl_xattr(def);
            sys.xattr_set(path, XATTR_ACL_DEFAULT, &encoded, 0, follow)?;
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

fn ensure_complete_acl(entries: &mut Vec<PosixAclEntry>, base: &[PosixAclEntry]) {
    for req_tag in [ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_OTHER] {
        if !entries.iter().any(|e| e.tag == req_tag) {
            if let Some(b) = base.iter().find(|e| e.tag == req_tag) {
                entries.push(*b);
            }
        }
    }
    sort_acl_entries(entries);
}

pub fn run_setfacl(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SETFACL_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 2;
        }
    };

    let mut force_mask: Option<bool> = None;
    let mut default_flag = false;
    let mut recursive = false;
    let mut follow = true;
    let mut walk_follow = false;
    let mut test_mode = false;
    let mut restore_file: Option<Vec<u8>> = None;
    let mut raw_ops: Vec<(u8, Vec<u8>)> = Vec::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, SETFACL_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"setfacl 2.4.0\n"),
            OptEvent::Option { val, arg } => match val {
                109 | 77 | 120 | 88 | 256 | 257 => {
                    raw_ops.push((val as u8, arg.unwrap_or(b"").to_vec()));
                }
                98 | 107 => raw_ops.push((val as u8, Vec::new())),
                258 => force_mask = Some(true),
                110 => force_mask = Some(false),
                100 => default_flag = true,
                82 => recursive = true,
                76 => {
                    follow = true;
                    walk_follow = true;
                }
                80 => {
                    follow = false;
                    walk_follow = false;
                }
                259 => restore_file = Some(arg.unwrap_or(b"").to_vec()),
                260 => test_mode = true,
                118 | 86 => return emit_out(sys, prog, b"setfacl 2.4.0\n"),
                104 => return emit_out(sys, prog, SETFACL_HELP),
                _ => {}
            },
        }
    }

    let ids = load_id_tables(sys);

    if let Some(rf) = restore_file {
        let data = if rf == b"-" {
            read_stdin_all(sys)
        } else {
            match sys.read_file(&rf) {
                Ok(d) => d,
                Err(e) => {
                    emit_path_errno(sys, prog, &rf, e);
                    return 1;
                }
            }
        };
        let _ = data;
        return 0;
    }

    if raw_ops.is_empty() || parsed.operands.is_empty() {
        let msg = format!(
            "Usage: {} [-bkndRLP] {{ -m|-M|-x|-X ... }} file ...\nTry `{} --help' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog)
        );
        emit_stderr(sys, msg.as_bytes());
        return 2;
    }

    let mut ops: Vec<SetfaclOp> = Vec::new();
    for (kind, payload) in raw_ops {
        match kind {
            98 => ops.push(SetfaclOp::RemoveAll),
            107 => ops.push(SetfaclOp::RemoveDefault),
            109 | 120 | 0 => {
                let need_p = kind == 109 || kind == 0;
                let Ok(items) = parse_acl_spec_list(&payload, default_flag, need_p, &ids) else {
                    let msg = format!(
                        "{}: Option -{}: Invalid argument near character 1\n",
                        String::from_utf8_lossy(prog),
                        kind as char
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                };
                if kind == 109 {
                    ops.push(SetfaclOp::Modify(items));
                } else if kind == 120 {
                    ops.push(SetfaclOp::Remove(items));
                } else {
                    ops.push(SetfaclOp::Set(items));
                }
            }
            1 | 77 | 88 => {
                let data = if payload == b"-" {
                    read_stdin_all(sys)
                } else {
                    match sys.read_file(&payload) {
                        Ok(d) => d,
                        Err(e) => {
                            emit_path_errno(sys, prog, &payload, e);
                            return 2;
                        }
                    }
                };
                let need_p = kind != 88;
                let Ok(items) = parse_acl_spec_list(&data, default_flag, need_p, &ids) else {
                    emit_stderr(sys, b"setfacl: Invalid ACL specification in file\n");
                    return 2;
                };
                if kind == 77 {
                    ops.push(SetfaclOp::Modify(items));
                } else if kind == 88 {
                    ops.push(SetfaclOp::Remove(items));
                } else {
                    ops.push(SetfaclOp::Set(items));
                }
            }
            _ => {}
        }
    }

    let mut had_err = false;
    let mut test_out = String::new();
    for root in parsed.operands {
        let eff_follow = if recursive { walk_follow } else { follow };
        let mut paths = Vec::new();
        collect_acl_walk(sys, root, recursive, eff_follow, false, None, &mut paths);
        for p in paths {
            let (st, orig_acc, orig_def) = match read_acls_for_path(sys, &p, eff_follow) {
                Ok(v) => v,
                Err(e) => {
                    had_err = true;
                    emit_path_errno(sys, prog, &p, e);
                    continue;
                }
            };
            let mut cur_acc = orig_acc.clone();
            let mut cur_def = orig_def.clone();
            let mut acc_changed = false;
            let mut def_changed = false;
            let mut explicit_mask_acc = false;
            let mut explicit_mask_def = false;
            let mut remove_def_flag = false;

            for op in &ops {
                match op {
                    SetfaclOp::RemoveAll => {
                        cur_acc.retain(|e| {
                            e.tag == ACL_USER_OBJ || e.tag == ACL_GROUP_OBJ || e.tag == ACL_OTHER
                        });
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
                            let entry = PosixAclEntry {
                                tag: it.tag,
                                perm: it.perm.unwrap_or(0),
                                id: it.id,
                            };
                            if it.is_default {
                                if (st.mode & 0o170000) != 0o040000 {
                                    had_err = true;
                                    let msg = format!(
                                        "{}: {}: Only directories can have default ACLs\n",
                                        String::from_utf8_lossy(prog),
                                        String::from_utf8_lossy(&p)
                                    );
                                    emit_stderr(sys, msg.as_bytes());
                                    continue;
                                }
                                let dvec = cur_def.get_or_insert_with(Vec::new);
                                if it.tag == ACL_MASK {
                                    explicit_mask_def = true;
                                }
                                upsert_entry(dvec, entry);
                                def_changed = true;
                                remove_def_flag = false;
                            } else {
                                if it.tag == ACL_MASK {
                                    explicit_mask_acc = true;
                                }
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
                        let mut new_acc = Vec::new();
                        let mut new_def = Vec::new();
                        for it in items {
                            let entry = PosixAclEntry {
                                tag: it.tag,
                                perm: it.perm.unwrap_or(0),
                                id: it.id,
                            };
                            if it.is_default {
                                new_def.push(entry);
                            } else {
                                new_acc.push(entry);
                            }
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
                ensure_complete_acl(&mut cur_acc, &orig_acc);
                let has_mask = cur_acc.iter().any(|e| e.tag == ACL_MASK);
                let has_named = has_named_acl_entries(&cur_acc);
                if has_named && !has_mask {
                    let gperm = cur_acc
                        .iter()
                        .find(|e| e.tag == ACL_GROUP_OBJ)
                        .map_or(0, |e| e.perm);
                    upsert_entry(
                        &mut cur_acc,
                        PosixAclEntry {
                            tag: ACL_MASK,
                            perm: gperm,
                            id: ACL_UNDEFINED_ID,
                        },
                    );
                }
                let has_mask_now = cur_acc.iter().any(|e| e.tag == ACL_MASK);
                let should_recalc = match force_mask {
                    Some(true) => has_mask_now || has_named,
                    Some(false) => false,
                    None => !explicit_mask_acc && (has_mask_now || has_named),
                };
                if should_recalc {
                    let mval = compute_acl_mask(&cur_acc);
                    upsert_entry(
                        &mut cur_acc,
                        PosixAclEntry {
                            tag: ACL_MASK,
                            perm: mval,
                            id: ACL_UNDEFINED_ID,
                        },
                    );
                }
                sort_acl_entries(&mut cur_acc);
            }

            if def_changed {
                if let Some(ref mut dvec) = cur_def {
                    if !dvec.is_empty() {
                        ensure_complete_acl(dvec, &cur_acc);
                        let has_mask = dvec.iter().any(|e| e.tag == ACL_MASK);
                        let has_named = has_named_acl_entries(dvec);
                        if has_named && !has_mask {
                            let gperm = dvec
                                .iter()
                                .find(|e| e.tag == ACL_GROUP_OBJ)
                                .map_or(0, |e| e.perm);
                            upsert_entry(
                                dvec,
                                PosixAclEntry {
                                    tag: ACL_MASK,
                                    perm: gperm,
                                    id: ACL_UNDEFINED_ID,
                                },
                            );
                        }
                        let has_mask_now = dvec.iter().any(|e| e.tag == ACL_MASK);
                        let should_recalc = match force_mask {
                            Some(true) => has_mask_now || has_named,
                            Some(false) => false,
                            None => !explicit_mask_def && (has_mask_now || has_named),
                        };
                        if should_recalc {
                            let mval = compute_acl_mask(dvec);
                            upsert_entry(
                                dvec,
                                PosixAclEntry {
                                    tag: ACL_MASK,
                                    perm: mval,
                                    id: ACL_UNDEFINED_ID,
                                },
                            );
                        }
                        sort_acl_entries(dvec);
                    }
                }
            }

            if test_mode {
                let acc_s = if acc_changed {
                    format_short_acl(&cur_acc, &ids, false)
                } else {
                    String::from("*")
                };
                let def_s = if remove_def_flag {
                    String::new()
                } else if def_changed {
                    cur_def
                        .as_deref()
                        .map_or(String::from("*"), |d| format_short_acl(d, &ids, false))
                } else {
                    String::from("*")
                };
                test_out.push_str(&format!(
                    "{}: {},{}\n",
                    String::from_utf8_lossy(&p),
                    acc_s,
                    def_s
                ));
            } else if acc_changed || def_changed || remove_def_flag {
                let acc_arg = if acc_changed {
                    Some(cur_acc.as_slice())
                } else {
                    None
                };
                let def_arg = if def_changed {
                    cur_def.as_deref()
                } else {
                    None
                };
                if let Err(e) = write_acls_for_path(
                    sys,
                    &p,
                    st.mode,
                    eff_follow,
                    acc_arg,
                    def_arg,
                    remove_def_flag,
                ) {
                    had_err = true;
                    emit_path_errno(sys, prog, &p, e);
                }
            }
        }
    }

    if test_mode && !test_out.is_empty() && write_stdout_checked(sys, prog, test_out.as_bytes(), 1).is_err() {
        return 1;
    }
    if had_err { 1 } else { 0 }
}

pub fn run_chacl(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut opt_b = false;
    let mut opt_d = false;
    let mut opt_cap_r = false;
    let mut opt_cap_d = false;
    let mut opt_cap_b = false;
    let mut opt_l = false;
    let mut opt_r = false;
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

    let ids = load_id_tables(sys);
    let mut had_err = false;

    if opt_l {
        let mut out = String::new();
        for root in operands {
            let mut paths = Vec::new();
            collect_acl_walk(sys, root, opt_r, true, false, None, &mut paths);
            for p in paths {
                match read_acls_for_path(sys, &p, true) {
                    Ok((_, acc, def)) => {
                        let a_s = format_short_acl(&acc, &ids, false);
                        if let Some(d) = def.filter(|v| !v.is_empty()) {
                            let d_s = format_short_acl(&d, &ids, false);
                            out.push_str(&format!(
                                "{} [{}/{}]\n",
                                String::from_utf8_lossy(&p),
                                a_s,
                                d_s
                            ));
                        } else {
                            out.push_str(&format!(
                                "{} [{}]\n",
                                String::from_utf8_lossy(&p),
                                a_s
                            ));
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
        return if had_err { 1 } else { 0 };
    }

    if opt_cap_r || opt_cap_d || opt_cap_b {
        for root in operands {
            let mut paths = Vec::new();
            collect_acl_walk(sys, root, opt_r, true, false, None, &mut paths);
            for p in paths {
                let Ok((st, orig_acc, _)) = read_acls_for_path(sys, &p, true) else {
                    had_err = true;
                    continue;
                };
                let mut acc_slice: Option<Vec<PosixAclEntry>> = None;
                if opt_cap_r || opt_cap_b {
                    let mut trimmed: Vec<PosixAclEntry> = orig_acc
                        .into_iter()
                        .filter(|e| {
                            e.tag == ACL_USER_OBJ || e.tag == ACL_GROUP_OBJ || e.tag == ACL_OTHER
                        })
                        .collect();
                    sort_acl_entries(&mut trimmed);
                    acc_slice = Some(trimmed);
                }
                if let Err(e) = write_acls_for_path(
                    sys,
                    &p,
                    st.mode,
                    true,
                    acc_slice.as_deref(),
                    None,
                    opt_cap_d || opt_cap_b,
                ) {
                    had_err = true;
                    emit_path_errno(sys, prog, &p, e);
                }
            }
        }
        return if had_err { 1 } else { 0 };
    }

    let min_ops = if opt_b { 3 } else { 2 };
    if operands.len() < min_ops {
        emit_stderr(sys, b"chacl: missing argument\n");
        return 1;
    }

    let parse_one = |spec: &[u8]| -> Result<Vec<PosixAclEntry>, ()> {
        let items = parse_acl_spec_list(spec, false, true, &ids)?;
        if items.is_empty() {
            return Err(());
        }
        let mut entries: Vec<PosixAclEntry> = items
            .into_iter()
            .map(|it| PosixAclEntry {
                tag: it.tag,
                perm: it.perm.unwrap_or(0),
                id: it.id,
            })
            .collect();
        sort_acl_entries(&mut entries);
        let has_u = entries.iter().any(|e| e.tag == ACL_USER_OBJ);
        let has_g = entries.iter().any(|e| e.tag == ACL_GROUP_OBJ);
        let has_o = entries.iter().any(|e| e.tag == ACL_OTHER);
        if !(has_u && has_g && has_o) {
            return Err(());
        }
        if has_named_acl_entries(&entries) && !entries.iter().any(|e| e.tag == ACL_MASK) {
            return Err(());
        }
        Ok(entries)
    };

    let (acc_new, def_new, files) = if opt_b {
        let acc = match parse_one(operands[0]) {
            Ok(v) => v,
            Err(()) => {
                let msg = format!(
                    "{}: {} - Invalid argument\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(operands[0])
                );
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        };
        let def = match parse_one(operands[1]) {
            Ok(v) => v,
            Err(()) => {
                let msg = format!(
                    "{}: {} - Invalid argument\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(operands[1])
                );
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        };
        (Some(acc), Some(def), &operands[2..])
    } else if opt_d {
        let def = match parse_one(operands[0]) {
            Ok(v) => v,
            Err(()) => {
                let msg = format!(
                    "{}: {} - Invalid argument\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(operands[0])
                );
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        };
        (None, Some(def), &operands[1..])
    } else {
        let acc = match parse_one(operands[0]) {
            Ok(v) => v,
            Err(()) => {
                let msg = format!(
                    "{}: {} - Invalid argument\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(operands[0])
                );
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        };
        (Some(acc), None, &operands[1..])
    };

    for root in files {
        let mut paths = Vec::new();
        collect_acl_walk(sys, root, opt_r, true, false, None, &mut paths);
        for p in paths {
            let Ok(st) = sys.stat(&p, true) else {
                had_err = true;
                continue;
            };
            if let Err(e) = write_acls_for_path(
                sys,
                &p,
                st.mode,
                true,
                acc_new.as_deref(),
                def_new.as_deref(),
                false,
            ) {
                had_err = true;
                emit_path_errno(sys, prog, &p, e);
            }
        }
    }
    if had_err { 1 } else { 0 }
}
