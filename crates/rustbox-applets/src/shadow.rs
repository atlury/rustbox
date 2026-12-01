// SPDX-License-Identifier: BSD-3-Clause

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::append_strerror;
use rustbox_core::procps_shadow::{
    subid_next_start, unix_sec_to_epoch_days, validate_crypt_password_hash,
};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, write_stdout_checked};
use crate::shadow_catalog::{CatalogReply, lookup_help, lookup_version};

fn normalize_shadow_name(program_name: &[u8]) -> &[u8] {
    let base = program_name.rsplit(|&b| b == b'/').next().unwrap_or(program_name);
    base.strip_prefix(b"shadow-").unwrap_or(base)
}

fn emit_catalog(sys: &mut dyn Sys, prog: &[u8], rep: CatalogReply) -> i32 {
    if !rep.stdout.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, rep.stdout, 1) {
            return c;
        }
    }
    if !rep.stderr.is_empty() {
        emit_stderr(sys, rep.stderr);
    }
    finish_stdout(sys, prog, rep.status, 1)
}

fn check_help_or_version(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> Option<i32> {
    for &a in args {
        if a == b"--" {
            break;
        }
        if a == b"--help" || (a == b"-h" && !matches!(prog, b"chage" | b"lastlog" | b"pwck" | b"grpck")) {
            if let Some(rep) = lookup_help(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
        if a == b"--version" {
            if let Some(rep) = lookup_version(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
    }
    None
}

fn join_prefix(prefix: Option<&[u8]>, rel: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(p) = prefix {
        if !p.is_empty() {
            out.extend_from_slice(p);
            if !p.ends_with(b"/") && !rel.starts_with(b"/") {
                out.push(b'/');
            }
            out.extend_from_slice(rel.strip_prefix(b"/").unwrap_or(rel));
            return out;
        }
    }
    if !rel.starts_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(rel);
    out
}

fn write_file_with_backup(sys: &mut dyn Sys, path: &[u8], new_bytes: &[u8], mode: u32) -> bool {
    if let Ok(old_bytes) = sys.read_file(path) {
        let mut bak = path.to_vec();
        bak.push(b'-');
        if let Ok(fd) = sys.open_truncate_target(&bak, false) {
            let _ = sys.ftruncate_fd(fd, 0);
            let _ = sys.write_fd(fd, &old_bytes);
            let _ = sys.close_fd(fd);
            let _ = sys.chmod_path(&bak, mode);
        }
    }
    if let Ok(fd) = sys.open_truncate_target(path, false) {
        let _ = sys.ftruncate_fd(fd, 0);
        let ok = sys.write_fd(fd, new_bytes).is_ok();
        let _ = sys.close_fd(fd);
        let _ = sys.chmod_path(path, mode);
        ok
    } else {
        false
    }
}

fn parse_u32_bytes(s: &[u8]) -> Option<u32> {
    core::str::from_utf8(s).ok()?.trim().parse().ok()
}

fn parse_u64_bytes(s: &[u8]) -> Option<u64> {
    core::str::from_utf8(s).ok()?.trim().parse().ok()
}

fn parse_lines(raw: &[u8]) -> Vec<Vec<u8>> {
    raw.split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| l.to_vec())
        .collect()
}

fn join_lines(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(l);
        out.push(b'\n');
    }
    out
}

fn split_colon(line: &[u8]) -> Vec<Vec<u8>> {
    line.split(|&b| b == b':').map(|s| s.to_vec()).collect()
}

fn join_colon(fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(b':');
        }
        out.extend_from_slice(f);
    }
    out
}

fn read_login_def(raw: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    for line in raw.split(|&b| b == b'\n') {
        let trim = line.split(|&b| b == b'#').next().unwrap_or(line);
        let parts: Vec<&[u8]> = trim
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() >= 2 && parts[0] == key {
            return Some(parts[1].to_vec());
        }
    }
    None
}

fn read_default_useradd(raw: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    for line in raw.split(|&b| b == b'\n') {
        if let Some(eq) = line.iter().position(|&b| b == b'=') {
            if &line[..eq] == key {
                return Some(line[eq + 1..].to_vec());
            }
        }
    }
    None
}

fn parse_prefix_flag<'a>(args: &[&'a [u8]]) -> (Option<&'a [u8]>, usize) {
    let mut prefix = None;
    let mut skip = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if (a == b"-P" || a == b"--prefix") && i + 1 < args.len() {
            prefix = Some(args[i + 1]);
            skip += 2;
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix(b"--prefix=") {
            prefix = Some(v);
            skip += 1;
        }
        i += 1;
    }
    let _ = skip;
    (prefix, 0)
}

fn run_getsubids(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut use_gid = false;
    let mut ops = Vec::new();
    for &a in args {
        if a == b"-g" {
            use_gid = true;
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
    }
    if ops.is_empty() {
        emit_stderr(sys, b"Error fetching ranges\n");
        return 1;
    }
    let user = ops[0];
    let path = if use_gid { b"/etc/subgid".as_slice() } else { b"/etc/subuid".as_slice() };
    let Ok(raw) = sys.read_file(path) else {
        emit_stderr(sys, b"Error fetching ranges\n");
        return 1;
    };
    let mut idx = 0usize;
    let mut out = Vec::new();
    for line in parse_lines(&raw) {
        let f = split_colon(&line);
        if f.len() >= 3 && f[0] == user {
            out.extend_from_slice(format!("{idx}: ").as_bytes());
            out.extend_from_slice(&f[0]);
            out.push(b' ');
            out.extend_from_slice(&f[1]);
            out.push(b' ');
            out.extend_from_slice(&f[2]);
            out.push(b'\n');
            idx += 1;
        }
    }
    if idx == 0 {
        emit_stderr(sys, b"Error fetching ranges\n");
        return 1;
    }
    match write_stdout_checked(sys, prog, &out, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn run_newidmap(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let msg = if prog == b"newgidmap" {
        b"usage: newgidmap <pid> <gid> <lowergid> <count> [ <gid> <lowergid> <count> ] ... \n".as_slice()
    } else {
        b"usage: newuidmap <pid> <uid> <loweruid> <count> [ <uid> <loweruid> <count> ] ... \n".as_slice()
    };
    if args.len() < 4 || (args.len() - 1) % 3 != 0 || parse_u32_bytes(args[0]).is_none() {
        emit_stderr(sys, msg);
        return 1;
    }
    for &tok in args {
        if parse_u32_bytes(tok).is_none() {
            emit_stderr(sys, msg);
            return 1;
        }
    }
    emit_stderr(sys, msg);
    1
}

fn run_nologin(prog: &[u8], _args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let payload = sys
        .read_file(b"/etc/nologin.txt")
        .unwrap_or_else(|_| b"This account is currently not available.\n".to_vec());
    let _ = write_stdout_checked(sys, prog, &payload, 1);
    1
}

fn run_chage(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut list_only = false;
    let mut d_arg: Option<&[u8]> = None;
    let mut m_arg: Option<&[u8]> = None;
    let mut max_arg: Option<&[u8]> = None;
    let mut warn_arg: Option<&[u8]> = None;
    let mut inact_arg: Option<&[u8]> = None;
    let mut expire_arg: Option<&[u8]> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-l" | b"--list" => list_only = true,
            b"-P" | b"--prefix" if i + 1 < args.len() => {
                i += 1;
                prefix = Some(args[i]);
            }
            b"-d" | b"--lastday" if i + 1 < args.len() => {
                i += 1;
                d_arg = Some(args[i]);
            }
            b"-m" | b"--mindays" if i + 1 < args.len() => {
                i += 1;
                m_arg = Some(args[i]);
            }
            b"-M" | b"--maxdays" if i + 1 < args.len() => {
                i += 1;
                max_arg = Some(args[i]);
            }
            b"-W" | b"--warndays" if i + 1 < args.len() => {
                i += 1;
                warn_arg = Some(args[i]);
            }
            b"-I" | b"--inactive" if i + 1 < args.len() => {
                i += 1;
                inact_arg = Some(args[i]);
            }
            b"-E" | b"--expiredate" if i + 1 < args.len() => {
                i += 1;
                expire_arg = Some(args[i]);
            }
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {}
        }
        i += 1;
    }

    if ops.is_empty() {
        return 2;
    }
    let user = ops[0];
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let pw_raw = sys.read_file(&pw_path).unwrap_or_default();
    let user_exists = parse_lines(&pw_raw)
        .into_iter()
        .any(|l| split_colon(&l).first().is_some_and(|u| u.as_slice() == user));
    if !user_exists {
        let mut msg = b"chage: user '".to_vec();
        msg.extend_from_slice(user);
        msg.extend_from_slice(b"' does not exist in /etc/passwd\n");
        emit_stderr(sys, &msg);
        return 1;
    }
    if list_only {
        return 0;
    }
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let Ok(sp_raw) = sys.read_file(&sp_path) else {
        return 1;
    };
    let mut lines = parse_lines(&sp_raw);
    for l in &mut lines {
        let mut f = split_colon(l);
        if f.len() >= 9 && f[0].as_slice() == user {
            if let Some(d) = d_arg {
                f[2] = d.to_vec();
            }
            // Match upstream shadow chage.c:597 (`spwent.sp_min = -1` when not explicitly managed).
            f[3] = m_arg.map_or_else(Vec::new, |v| v.to_vec());
            if let Some(mx) = max_arg {
                f[4] = mx.to_vec();
            }
            if let Some(wn) = warn_arg {
                f[5] = wn.to_vec();
            }
            if let Some(inact) = inact_arg {
                f[6] = inact.to_vec();
            }
            if let Some(ex) = expire_arg {
                f[7] = ex.to_vec();
            }
            *l = join_colon(&f);
        }
    }
    let new_bytes = join_lines(&lines);
    if !write_file_with_backup(sys, &sp_path, &new_bytes, 0o600) {
        return 1;
    }
    0
}

fn run_chpasswd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut encrypted = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if (a == b"-P" || a == b"--prefix") && i + 1 < args.len() {
            i += 1;
            prefix = Some(args[i]);
        } else if a == b"-e" || a == b"--encrypted" {
            encrypted = true;
        }
        i += 1;
    }
    let mut stdin_buf = Vec::new();
    let mut tmp = [0u8; 4096];
    while let Ok(n) = sys.read_stdin(&mut tmp) {
        if n == 0 {
            break;
        }
        stdin_buf.extend_from_slice(&tmp[..n]);
    }
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let sp_raw = sys.read_file(&sp_path).unwrap_or_default();
    let mut lines = parse_lines(&sp_raw);
    let mut err_seen = false;
    for (idx, rec) in parse_lines(&stdin_buf).iter().enumerate() {
        let ln = idx + 1;
        let Some(col) = rec.iter().position(|&b| b == b':') else {
            continue;
        };
        let user = &rec[..col];
        let pass = &rec[col + 1..];
        if encrypted && !validate_crypt_password_hash(pass) {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog);
            msg.extend_from_slice(format!(": (line {ln}, user ").as_bytes());
            msg.extend_from_slice(user);
            msg.extend_from_slice(b") invalid password hash\n");
            emit_stderr(sys, &msg);
            err_seen = true;
            continue;
        }
        for l in &mut lines {
            let mut f = split_colon(l);
            if f.len() >= 2 && f[0].as_slice() == user {
                f[1] = pass.to_vec();
                *l = join_colon(&f);
            }
        }
    }
    if err_seen {
        let mut msg = Vec::new();
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b": error detected, changes ignored\n");
        emit_stderr(sys, &msg);
        return 1;
    }
    if !write_file_with_backup(sys, &sp_path, &join_lines(&lines), 0o600) {
        return 1;
    }
    0
}

fn run_groupadd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut gid: Option<u32> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if (a == b"-P" || a == b"--prefix") && i + 1 < args.len() {
            i += 1;
            prefix = Some(args[i]);
        } else if (a == b"-g" || a == b"--gid") && i + 1 < args.len() {
            i += 1;
            gid = parse_u32_bytes(args[i]);
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }
    let Some(&group) = ops.first() else {
        return 2;
    };
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());
    let chosen_gid = gid.unwrap_or_else(|| {
        let mut mx = 999u32;
        for l in &gr_lines {
            let f = split_colon(l);
            if let Some(g) = f.get(2).and_then(|v| parse_u32_bytes(v)) {
                if g < 65534 && g > mx {
                    mx = g;
                }
            }
        }
        mx + 1
    });
    let mut gr_entry = group.to_vec();
    gr_entry.extend_from_slice(format!(":x:{chosen_gid}:").as_bytes());
    gr_lines.push(gr_entry);
    let mut gs_entry = group.to_vec();
    gs_entry.extend_from_slice(b":!::");
    gs_lines.push(gs_entry);
    write_file_with_backup(sys, &gr_path, &join_lines(&gr_lines), 0o644);
    write_file_with_backup(sys, &gs_path, &join_lines(&gs_lines), 0o600);
    0
}

fn run_groupdel(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if (a == b"-P" || a == b"--prefix") && i + 1 < args.len() {
            i += 1;
            prefix = Some(args[i]);
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }
    let Some(&group) = ops.first() else {
        return 2;
    };
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());
    gr_lines.retain(|l| split_colon(l).first().is_none_or(|g| g.as_slice() != group));
    gs_lines.retain(|l| split_colon(l).first().is_none_or(|g| g.as_slice() != group));
    write_file_with_backup(sys, &gr_path, &join_lines(&gr_lines), 0o644);
    write_file_with_backup(sys, &gs_path, &join_lines(&gs_lines), 0o600);
    0
}

fn run_groupmod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut new_name: Option<&[u8]> = None;
    let mut new_gid: Option<u32> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if (a == b"-P" || a == b"--prefix") && i + 1 < args.len() {
            i += 1;
            prefix = Some(args[i]);
        } else if (a == b"-n" || a == b"--new-name") && i + 1 < args.len() {
            i += 1;
            new_name = Some(args[i]);
        } else if (a == b"-g" || a == b"--gid") && i + 1 < args.len() {
            i += 1;
            new_gid = parse_u32_bytes(args[i]);
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }
    let Some(&group) = ops.first() else {
        return 2;
    };
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());
    for l in &mut gr_lines {
        let mut f = split_colon(l);
        if f.len() >= 3 && f[0].as_slice() == group {
            if let Some(nn) = new_name {
                f[0] = nn.to_vec();
            }
            if let Some(ng) = new_gid {
                f[2] = format!("{ng}").into_bytes();
            }
            *l = join_colon(&f);
        }
    }
    for l in &mut gs_lines {
        let mut f = split_colon(l);
        if !f.is_empty() && f[0].as_slice() == group {
            if let Some(nn) = new_name {
                f[0] = nn.to_vec();
            }
            *l = join_colon(&f);
        }
    }
    write_file_with_backup(sys, &gr_path, &join_lines(&gr_lines), 0o644);
    write_file_with_backup(sys, &gs_path, &join_lines(&gs_lines), 0o600);
    0
}

fn run_useradd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut comment: Vec<u8> = Vec::new();
    let mut home_arg: Option<Vec<u8>> = None;
    let mut shell_arg: Option<Vec<u8>> = None;
    let mut no_create_home = false;
    let mut create_home = false;
    let mut no_user_group = false;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-P" | b"--prefix" if i + 1 < args.len() => {
                i += 1;
                prefix = Some(args[i]);
            }
            b"-u" | b"--uid" if i + 1 < args.len() => {
                i += 1;
                uid = parse_u32_bytes(args[i]);
            }
            b"-g" | b"--gid" if i + 1 < args.len() => {
                i += 1;
                gid = parse_u32_bytes(args[i]);
            }
            b"-c" | b"--comment" if i + 1 < args.len() => {
                i += 1;
                comment = args[i].to_vec();
            }
            b"-d" | b"--home-dir" if i + 1 < args.len() => {
                i += 1;
                home_arg = Some(args[i].to_vec());
            }
            b"-s" | b"--shell" if i + 1 < args.len() => {
                i += 1;
                shell_arg = Some(args[i].to_vec());
            }
            b"-M" | b"--no-create-home" => no_create_home = true,
            b"-m" | b"--create-home" => create_home = true,
            b"-N" | b"--no-user-group" => no_user_group = true,
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {}
        }
        i += 1;
    }
    let Some(&login) = ops.first() else {
        return 2;
    };
    let defs_raw = sys.read_file(&join_prefix(prefix, b"etc/login.defs")).unwrap_or_default();
    let dflt_raw = sys
        .read_file(&join_prefix(prefix, b"etc/default/useradd"))
        .unwrap_or_default();

    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let mut pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    let mut sp_lines = parse_lines(&sys.read_file(&sp_path).unwrap_or_default());

    let uid_min = read_login_def(&defs_raw, b"UID_MIN")
        .and_then(|v| parse_u32_bytes(&v))
        .unwrap_or(1000);
    let chosen_uid = uid.unwrap_or_else(|| {
        let mut mx = uid_min.saturating_sub(1);
        for l in &pw_lines {
            let f = split_colon(l);
            if let Some(u) = f.get(2).and_then(|v| parse_u32_bytes(v)) {
                if u < 65534 && u > mx {
                    mx = u;
                }
            }
        }
        mx + 1
    });
    let dflt_gid = read_default_useradd(&dflt_raw, b"GROUP")
        .and_then(|v| parse_u32_bytes(&v))
        .unwrap_or(chosen_uid);
    let chosen_gid = gid.unwrap_or(dflt_gid);
    let _ = no_user_group;

    let home_base = read_default_useradd(&dflt_raw, b"HOME").unwrap_or_else(|| b"/home".to_vec());
    let home = home_arg.unwrap_or_else(|| {
        let mut h = home_base;
        if !h.ends_with(b"/") {
            h.push(b'/');
        }
        h.extend_from_slice(login);
        h
    });
    let shell = shell_arg.unwrap_or_else(|| {
        read_default_useradd(&dflt_raw, b"SHELL").unwrap_or_else(|| b"/bin/sh".to_vec())
    });

    let mut pw_ent = login.to_vec();
    pw_ent.extend_from_slice(format!(":x:{chosen_uid}:{chosen_gid}:").as_bytes());
    pw_ent.extend_from_slice(&comment);
    pw_ent.push(b':');
    pw_ent.extend_from_slice(&home);
    pw_ent.push(b':');
    pw_ent.extend_from_slice(&shell);
    pw_lines.push(pw_ent);

    let today = unix_sec_to_epoch_days(sys.clock_realtime_sec().unwrap_or(0).max(0) as u64);
    let mut sp_ent = login.to_vec();
    sp_ent.extend_from_slice(format!(":!:{today}::::::").as_bytes());
    sp_lines.push(sp_ent);

    write_file_with_backup(sys, &pw_path, &join_lines(&pw_lines), 0o644);
    write_file_with_backup(sys, &sp_path, &join_lines(&sp_lines), 0o600);

    for (rel, min_key, cnt_key, def_min) in [
        (b"etc/subuid".as_slice(), b"SUB_UID_MIN".as_slice(), b"SUB_UID_COUNT".as_slice(), 100000u64),
        (b"etc/subgid".as_slice(), b"SUB_GID_MIN".as_slice(), b"SUB_GID_COUNT".as_slice(), 100000u64),
    ] {
        let p = join_prefix(prefix, rel);
        if let Ok(raw) = sys.read_file(&p) {
            let min_b = read_login_def(&defs_raw, min_key)
                .and_then(|v| parse_u64_bytes(&v))
                .unwrap_or(def_min);
            let cnt = read_login_def(&defs_raw, cnt_key)
                .and_then(|v| parse_u64_bytes(&v))
                .unwrap_or(65536);
            let mut lines = parse_lines(&raw);
            let mut max_end = 0u64;
            for l in &lines {
                let f = split_colon(l);
                if f.len() >= 3 {
                    if let (Some(s), Some(c)) = (parse_u64_bytes(&f[1]), parse_u64_bytes(&f[2])) {
                        let e = s.saturating_add(c);
                        if e > max_end {
                            max_end = e;
                        }
                    }
                }
            }
            let start = subid_next_start(max_end, min_b);
            let mut ent = login.to_vec();
            ent.extend_from_slice(format!(":{start}:{cnt}").as_bytes());
            lines.push(ent);
            write_file_with_backup(sys, &p, &join_lines(&lines), 0o644);
        }
    }

    if !no_create_home && create_home {
        let hp = join_prefix(prefix, &home);
        let _ = sys.mkdir(&hp, 0o755);
    }
    // Mirror upstream useradd mail spool touch attempt when CREATE_MAIL_SPOOL fails:
    let mut mbox = join_prefix(prefix, b"var/mail/");
    mbox.extend_from_slice(login);
    if let Err(e) = sys.create_file_excl(&mbox, 0o600) {
        let mut msg = b"Creating mailbox file: ".to_vec();
        append_strerror(&mut msg, e);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
    }
    0
}

fn remove_member_from_group_lines(lines: &mut [Vec<u8>], user: &[u8]) {
    for l in lines {
        let mut f = split_colon(l);
        if f.len() >= 4 && !f[3].is_empty() {
            let kept: Vec<Vec<u8>> = f[3]
                .split(|&b| b == b',')
                .filter(|m| *m != user)
                .map(|m| m.to_vec())
                .collect();
            let mut mems = Vec::new();
            for (idx, m) in kept.iter().enumerate() {
                if idx > 0 {
                    mems.push(b',');
                }
                mems.extend_from_slice(m);
            }
            f[3] = mems;
            *l = join_colon(&f);
        }
    }
}

fn run_userdel(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if (a == b"-P" || a == b"--prefix") && i + 1 < args.len() {
            i += 1;
            prefix = Some(args[i]);
        } else if !a.starts_with(b"-") {
            ops.push(a);
        }
        i += 1;
    }
    let Some(&login) = ops.first() else {
        return 2;
    };
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let sp_path = join_prefix(prefix, b"etc/shadow");
    let gr_path = join_prefix(prefix, b"etc/group");
    let gs_path = join_prefix(prefix, b"etc/gshadow");

    let mut pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    let mut sp_lines = parse_lines(&sys.read_file(&sp_path).unwrap_or_default());
    let mut gr_lines = parse_lines(&sys.read_file(&gr_path).unwrap_or_default());
    let mut gs_lines = parse_lines(&sys.read_file(&gs_path).unwrap_or_default());

    pw_lines.retain(|l| split_colon(l).first().is_none_or(|u| u.as_slice() != login));
    sp_lines.retain(|l| split_colon(l).first().is_none_or(|u| u.as_slice() != login));
    remove_member_from_group_lines(&mut gr_lines, login);
    remove_member_from_group_lines(&mut gs_lines, login);

    write_file_with_backup(sys, &pw_path, &join_lines(&pw_lines), 0o644);
    write_file_with_backup(sys, &sp_path, &join_lines(&sp_lines), 0o600);
    write_file_with_backup(sys, &gr_path, &join_lines(&gr_lines), 0o644);
    write_file_with_backup(sys, &gs_path, &join_lines(&gs_lines), 0o600);
    0
}

fn run_usermod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut prefix: Option<&[u8]> = None;
    let mut comment: Option<&[u8]> = None;
    let mut home: Option<&[u8]> = None;
    let mut shell: Option<&[u8]> = None;
    let mut new_login: Option<&[u8]> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-P" | b"--prefix" if i + 1 < args.len() => {
                i += 1;
                prefix = Some(args[i]);
            }
            b"-c" | b"--comment" if i + 1 < args.len() => {
                i += 1;
                comment = Some(args[i]);
            }
            b"-d" | b"--home" if i + 1 < args.len() => {
                i += 1;
                home = Some(args[i]);
            }
            b"-s" | b"--shell" if i + 1 < args.len() => {
                i += 1;
                shell = Some(args[i]);
            }
            b"-l" | b"--login" if i + 1 < args.len() => {
                i += 1;
                new_login = Some(args[i]);
            }
            b"-u" | b"--uid" if i + 1 < args.len() => {
                i += 1;
                uid = parse_u32_bytes(args[i]);
            }
            b"-g" | b"--gid" if i + 1 < args.len() => {
                i += 1;
                gid = parse_u32_bytes(args[i]);
            }
            _ if !a.starts_with(b"-") => ops.push(a),
            _ => {}
        }
        i += 1;
    }
    let Some(&login) = ops.first() else {
        return 2;
    };
    let pw_path = join_prefix(prefix, b"etc/passwd");
    let mut pw_lines = parse_lines(&sys.read_file(&pw_path).unwrap_or_default());
    for l in &mut pw_lines {
        let mut f = split_colon(l);
        if f.len() >= 7 && f[0].as_slice() == login {
            if let Some(nl) = new_login {
                f[0] = nl.to_vec();
            }
            if let Some(u) = uid {
                f[2] = format!("{u}").into_bytes();
            }
            if let Some(g) = gid {
                f[3] = format!("{g}").into_bytes();
            }
            if let Some(c) = comment {
                f[4] = c.to_vec();
            }
            if let Some(h) = home {
                f[5] = h.to_vec();
            }
            if let Some(s) = shell {
                f[6] = s.to_vec();
            }
            *l = join_colon(&f);
        }
    }
    write_file_with_backup(sys, &pw_path, &join_lines(&pw_lines), 0o644);
    0
}

fn run_faillog_or_lastlog(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let (prefix, _) = parse_prefix_flag(args);
    let _ = prefix;
    0
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = normalize_shadow_name(program_name);
    match prog {
        b"getsubids" => run_getsubids(prog, args, sys),
        b"newuidmap" | b"newgidmap" => run_newidmap(prog, args, sys),
        b"nologin" => run_nologin(prog, args, sys),
        b"chage" => run_chage(prog, args, sys),
        b"chpasswd" | b"chgpasswd" => run_chpasswd(prog, args, sys),
        b"groupadd" => run_groupadd(prog, args, sys),
        b"groupdel" => run_groupdel(prog, args, sys),
        b"groupmod" => run_groupmod(prog, args, sys),
        b"useradd" => run_useradd(prog, args, sys),
        b"userdel" => run_userdel(prog, args, sys),
        b"usermod" => run_usermod(prog, args, sys),
        b"faillog" | b"lastlog" => run_faillog_or_lastlog(prog, args, sys),
        b"chfn" | b"chsh" | b"gpasswd" | b"grpck" | b"grpconv" | b"grpunconv" | b"login"
        | b"newgrp" | b"newusers" | b"passwd" | b"pwck" | b"pwconv" | b"pwunconv" | b"su"
        | b"vipw" | b"sg" | b"vigr" => {
            if let Some(rc) = check_help_or_version(prog, args, sys) {
                return rc;
            }
            if let Some(rep) = lookup_help(prog) {
                return emit_catalog(sys, prog, rep);
            }
            1
        }
        _ => 127,
    }
}
