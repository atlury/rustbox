// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    scols_column_width, scols_escape_json, scols_escape_pairs, scols_escape_raw,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 28] = [
    OptSpec { long: "acc-expiration", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "colon-separate", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "export", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "failed", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "supp-groups", short: Some(b'G'), arg_kind: OptArgKind::None, val: b'G' as i32 },
    OptSpec { long: "groups", short: Some(b'g'), arg_kind: OptArgKind::Required, val: b'g' as i32 },
    OptSpec { long: "last", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "logins", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "newline", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "noheadings", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "notruncate", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "pwd", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "system-accs", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "time-format", short: None, arg_kind: OptArgKind::Required, val: 259 },
    OptSpec { long: "user-accs", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "shell", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
    OptSpec { long: "context", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "print0", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "wtmp-file", short: None, arg_kind: OptArgKind::Required, val: 260 },
    OptSpec { long: "btmp-file", short: None, arg_kind: OptArgKind::Required, val: 261 },
    OptSpec { long: "lastlog-file", short: None, arg_kind: OptArgKind::Required, val: 262 },
    OptSpec { long: "lastlog2-file", short: None, arg_kind: OptArgKind::Required, val: 263 },
    OptSpec { long: "list-columns", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

const EXTRA_SPEC: [OptSpec<'static>; 1] = [OptSpec {
    long: "",
    short: Some(b'V'),
    arg_kind: OptArgKind::None,
    val: b'V' as i32,
}];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [<username>]\n\nDisplay information about known users in the system.\n\nOptions:\n -a, --acc-expiration     display info about passwords expiration\n -c, --colon-separate     display data in a format similar to /etc/passwd\n -e, --export             display in an export-able output format\n -f, --failed             display data about the users' last failed logins\n -G, --supp-groups        display information about groups\n -g, --groups=<groups>    display users belonging to a group in <groups>\n -L, --last               show info about the users' last login sessions\n -l, --logins=<logins>    display only users from <logins>\n -n, --newline            display each piece of information on a new line\n     --noheadings         don't print headings\n     --notruncate         don't truncate output\n -o, --output[=<list>]    define the columns to output\n     --output-all         output all columns\n -p, --pwd                display information related to login by password\n -r, --raw                display in raw mode\n -J, --json               display in JSON format mode\n -s, --system-accs        display system accounts\n     --time-format=<type> display dates in short, full or iso format\n -u, --user-accs          display user accounts\n -y, --shell              use column names to be usable as shell variable identifiers\n -Z, --context            display SELinux contexts\n -z, --print0             delimit user entries with a nul character\n     --wtmp-file <path>   set an alternate path for wtmp\n     --btmp-file <path>   set an alternate path for btmp\n     --lastlog-file <path>\n                          set an alternate path for lastlog\n     --lastlog2-file <path>\n                          set an alternate path for lastlog2\n\n -H, --list-columns       list the available columns\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see lslogins(1).\n"
    )
    .into_bytes()
}

struct UserRow {
    user: String,
    uid: u32,
    gid: u32,
    gecos: String,
    home: String,
    shell: String,
    primary_group: String,
    supp_groups: String,
    supp_gids: String,
    nologin: bool,
    pwd_lock: bool,
    pwd_empty: bool,
}

struct GroupEntry {
    name: String,
    gid: u32,
    members: Vec<String>,
}

fn read_login_defs_bounds(sys: &dyn Sys) -> (u32, u32, u32, u32) {
    let mut uid_min = 1000u32;
    let mut uid_max = 60000u32;
    let mut sys_uid_min = 101u32;
    let mut sys_uid_max = 999u32;
    let data = sys.read_file(b"/etc/login.defs").unwrap_or_default();
    for raw_line in data.split(|&b| b == b'\n') {
        let mut line = raw_line;
        if let Some(h) = line.iter().position(|&b| b == b'#') {
            line = &line[..h];
        }
        let s = String::from_utf8_lossy(line);
        let mut toks = s.split_whitespace();
        let Some(k) = toks.next() else {
            continue;
        };
        let Some(v) = toks.next() else {
            continue;
        };
        if let Ok(num) = v.parse::<u32>() {
            match k {
                "UID_MIN" => uid_min = num,
                "UID_MAX" => uid_max = num,
                "SYS_UID_MIN" => sys_uid_min = num,
                "SYS_UID_MAX" => sys_uid_max = num,
                _ => {}
            }
        }
    }
    (uid_min, uid_max, sys_uid_min, sys_uid_max)
}

fn parse_groups(sys: &dyn Sys) -> Vec<GroupEntry> {
    let data = sys.read_file(b"/etc/group").unwrap_or_default();
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if f.len() < 4 {
            continue;
        }
        let Some(gid) = core::str::from_utf8(f[2]).ok().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let members = String::from_utf8_lossy(f[3])
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.into())
            .collect();
        out.push(GroupEntry {
            name: String::from_utf8_lossy(f[0]).into_owned(),
            gid,
            members,
        });
    }
    out
}

fn is_right_aligned(col: &str) -> bool {
    matches!(col, "UID" | "GID" | "PROC")
}

fn format_cell(r: &UserRow, col: &str) -> String {
    match col {
        "USER" => r.user.clone(),
        "UID" => format!("{}", r.uid),
        "GID" => format!("{}", r.gid),
        "GROUP" => r.primary_group.clone(),
        "SUPP-GROUPS" => r.supp_groups.clone(),
        "SUPP-GIDS" => r.supp_gids.clone(),
        "GECOS" => r.gecos.clone(),
        "HOMEDIR" => r.home.clone(),
        "SHELL" => r.shell.clone(),
        "NOLOGIN" => String::from(if r.nologin { "1" } else { "0" }),
        "PWD-LOCK" => String::from(if r.pwd_lock { "1" } else { "0" }),
        "PWD-EMPTY" => String::from(if r.pwd_empty { "1" } else { "0" }),
        "PWD-DENY" => String::from(if r.pwd_lock { "1" } else { "0" }),
        "PROC" => String::from("0"),
        _ => String::new(),
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut all_specs = Vec::with_capacity(SPECS.len() + EXTRA_SPEC.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&EXTRA_SPEC);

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

    let mut noheadings = false;
    let mut raw = false;
    let mut json = false;
    let mut colon = false;
    let mut export = false;
    let mut newline = false;
    let mut print0 = false;
    let mut want_sys = false;
    let mut want_user = false;
    let mut logins_filter: Option<Vec<String>> = None;
    let mut groups_filter: Option<Vec<String>> = None;
    let mut cols: Vec<String> = alloc::vec![
        "UID".into(),
        "USER".into(),
        "PROC".into(),
        "PWD-LOCK".into(),
        "PWD-DENY".into(),
        "LAST-LOGIN".into(),
        "GECOS".into(),
    ];

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let p = String::from_utf8_lossy(prog);
                let v = format!("{p} from util-linux 2.42.4 (features: lastlog2)\n");
                return emit_out(sys, prog, v.as_bytes());
            }
            OptEvent::Option { val, arg } => match val {
                99 => colon = true,
                101 => export = true,
                103 => {
                    groups_filter = Some(
                        String::from_utf8_lossy(arg.unwrap_or(b""))
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(|s| s.into())
                            .collect(),
                    );
                }
                108 => {
                    logins_filter = Some(
                        String::from_utf8_lossy(arg.unwrap_or(b""))
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(|s| s.into())
                            .collect(),
                    );
                }
                110 => newline = true,
                111 => {
                    cols = String::from_utf8_lossy(arg.unwrap_or(b""))
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_uppercase())
                        .collect();
                }
                114 => raw = true,
                74 => json = true,
                115 => want_sys = true,
                117 => want_user = true,
                122 => print0 = true,
                256 => noheadings = true,
                72 => {
                    let msg = b"USER UID GID GROUP SUPP-GROUPS SUPP-GIDS GECOS HOMEDIR SHELL NOLOGIN PWD-LOCK PWD-EMPTY PWD-DENY PROC LAST-LOGIN\n";
                    return emit_out(sys, prog, msg);
                }
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let p = String::from_utf8_lossy(prog);
                    let v = format!("{p} from util-linux 2.42.4 (features: lastlog2)\n");
                    return emit_out(sys, prog, v.as_bytes());
                }
                _ => {}
            },
        }
    }

    if let Some(pos_user) = parsed.operands.first() {
        if logins_filter.is_some() {
            let _ = emit_stderr(sys, b"lslogins: --logins and username argument are mutually exclusive\n");
            return 1;
        }
        logins_filter = Some(alloc::vec![String::from_utf8_lossy(pos_user).into_owned()]);
    }

    let (uid_min, uid_max, sys_uid_min, sys_uid_max) = read_login_defs_bounds(sys);
    let groups = parse_groups(sys);
    let passwd_data = sys.read_file(b"/etc/passwd").unwrap_or_default();

    let mut allowed_group_members: Option<BTreeSet<String>> = None;
    if let Some(ref gfilter) = groups_filter {
        let mut set = BTreeSet::new();
        for gtok in gfilter {
            let gid_num = gtok.parse::<u32>().ok();
            for ge in &groups {
                if &ge.name == gtok || gid_num == Some(ge.gid) {
                    for m in &ge.members {
                        set.insert(m.clone());
                    }
                }
            }
        }
        allowed_group_members = Some(set);
    }

    let mut rows: Vec<UserRow> = Vec::new();
    let mut seen_uids = BTreeSet::new();
    for line in passwd_data.split(|&b| b == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if f.len() < 7 {
            continue;
        }
        let Ok(uid) = core::str::from_utf8(f[2]).ok().and_then(|s| s.parse::<u32>().ok()).ok_or(()) else {
            continue;
        };
        let gid = core::str::from_utf8(f[3]).ok().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let user = String::from_utf8_lossy(f[0]).into_owned();
        if let Some(ref lfilter) = logins_filter {
            let matches_login = lfilter.iter().any(|tok| {
                tok == &user || tok.parse::<u32>().ok() == Some(uid)
            });
            if !matches_login {
                continue;
            }
        }
        if let Some(ref gset) = allowed_group_members {
            if !gset.contains(&user) {
                continue;
            }
        }
        if want_sys || want_user {
            let is_sys = uid >= sys_uid_min && uid <= sys_uid_max;
            let is_usr = uid == 0 || user == "nfsnobody" || (uid >= uid_min && uid <= uid_max);
            if !((want_sys && is_sys) || (want_user && is_usr)) {
                continue;
            }
        }
        if !seen_uids.insert(uid) {
            continue;
        }
        let primary_group = groups
            .iter()
            .find(|g| g.gid == gid)
            .map(|g| g.name.clone())
            .unwrap_or_default();
        let mut s_names = Vec::new();
        let mut s_gids = Vec::new();
        for g in &groups {
            if g.members.iter().any(|m| m == &user) {
                s_names.push(g.name.clone());
                s_gids.push(format!("{}", g.gid));
            }
        }
        let shell = String::from_utf8_lossy(f[6]).into_owned();
        let nologin = shell.ends_with("/nologin") || shell.ends_with("/false");
        let pw = f[1];
        let pwd_empty = pw.is_empty();
        let pwd_lock = pw.starts_with(b"!") || pw.starts_with(b"*");
        rows.push(UserRow {
            user,
            uid,
            gid,
            gecos: String::from_utf8_lossy(f[4]).into_owned(),
            home: String::from_utf8_lossy(f[5]).into_owned(),
            shell,
            primary_group,
            supp_groups: s_names.join(","),
            supp_gids: s_gids.join(","),
            nologin,
            pwd_lock,
            pwd_empty,
        });
    }

    rows.sort_by_key(|r| r.uid);
    if rows.is_empty() {
        return 0;
    }

    let line_end = if print0 { '\0' } else { '\n' };
    if json {
        let mut out = String::from("{\n   \"logins\": [\n");
        for (ri, r) in rows.iter().enumerate() {
            if ri == 0 {
                out.push_str("      {\n");
            } else {
                out.push_str(",{\n");
            }
            for (ci, col) in cols.iter().enumerate() {
                let val = scols_escape_json(&format_cell(r, col));
                let key = scols_escape_json(&col.to_ascii_lowercase());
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
        .map(|r| cols.iter().map(|c| format_cell(r, c)).collect())
        .collect();

    let mut out = String::new();
    if colon || raw || export || newline {
        let sep = if colon { ":" } else { " " };
        if raw && !noheadings {
            out.push_str(&cols.join(" "));
            out.push(line_end);
        }
        for row in &table {
            if export || newline {
                for (ci, c) in cols.iter().enumerate() {
                    let esc = scols_escape_pairs(&row[ci]);
                    out.push_str(&format!("{c}=\"{esc}\"{}", if newline { "\n" } else { " " }));
                }
                if !newline {
                    out.push(line_end);
                }
            } else if raw {
                let esc_row: Vec<String> = row.iter().map(|v| scols_escape_raw(v)).collect();
                out.push_str(&esc_row.join(sep));
                out.push(line_end);
            } else {
                out.push_str(&row.join(sep));
                out.push(line_end);
            }
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let widths: Vec<usize> = (0..cols.len())
        .map(|ci| {
            let wmax = table.iter().map(|r| r[ci].len()).max().unwrap_or(0);
            scols_column_width(wmax, cols[ci].len(), 0, noheadings)
        })
        .collect();
    if !noheadings {
        for (ci, h) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let right = is_right_aligned(h);
            if ci + 1 == cols.len() && !right {
                out.push_str(h);
            } else if right {
                out.push_str(&format!("{h:>w$}", w = widths[ci]));
            } else {
                out.push_str(&format!("{h:<w$}", w = widths[ci]));
            }
        }
        out.push(line_end);
    }
    for row in &table {
        for (ci, cell) in row.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let right = is_right_aligned(&cols[ci]);
            if ci + 1 == cols.len() && !right {
                out.push_str(cell);
            } else if right {
                out.push_str(&format!("{cell:>w$}", w = widths[ci]));
            } else {
                out.push_str(&format!("{cell:<w$}", w = widths[ci]));
            }
        }
        out.push(line_end);
    }
    emit_out(sys, prog, out.as_bytes())
}
