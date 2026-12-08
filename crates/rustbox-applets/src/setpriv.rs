// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::{lookup_group_by_name, lookup_passwd_by_name};
use rustbox_core::signal::operand2sig;
use rustbox_core::util_linux::{
    cap_bit_mask, cap_word_index, format_ul_errexec, format_ul_try_help, format_ul_version,
    format_ul_warn, format_ul_warnx, parse_ul_pid_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SETPRIV_EXIT_PRIVERR: i32 = 127;

const PR_SET_PDEATHSIG: i32 = 1;
const PR_GET_KEEPCAPS: i32 = 7;
const PR_SET_KEEPCAPS: i32 = 8;
const PR_CAPBSET_READ: i32 = 23;
const PR_CAPBSET_DROP: i32 = 24;
const PR_GET_SECUREBITS: i32 = 27;
const PR_SET_SECUREBITS: i32 = 28;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const PR_GET_NO_NEW_PRIVS: i32 = 39;
const PR_CAP_AMBIENT: i32 = 47;
const PR_CAP_AMBIENT_IS_SET: u64 = 1;
const PR_CAP_AMBIENT_RAISE: u64 = 2;
const PR_CAP_AMBIENT_LOWER: u64 = 3;

const SECBIT_NOROOT: i32 = 1 << 0;
const SECBIT_NOROOT_LOCKED: i32 = 1 << 1;
const SECBIT_NO_SETUID_FIXUP: i32 = 1 << 2;
const SECBIT_NO_SETUID_FIXUP_LOCKED: i32 = 1 << 3;
const SECBIT_KEEP_CAPS: i32 = 1 << 4;
const SECBIT_KEEP_CAPS_LOCKED: i32 = 1 << 5;

const CAP_NAMES: [&str; 41] = [
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid",
    "setuid", "setpcap", "linux_immutable", "net_bind_service", "net_broadcast",
    "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio",
    "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
    "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write",
    "audit_control", "setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm",
    "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
];

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("setpriv");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [options] <program> [<argument>...]\n\n",
            "Run a program with different privilege settings.\n\n",
            "Options:\n",
            " -d, --dump                  show current state (and do not exec)\n",
            " --nnp, --no-new-privs       disallow granting new privileges\n",
            " --ambient-caps <caps>       set ambient capabilities\n",
            " --inh-caps <caps>           set inheritable capabilities\n",
            " --bounding-set <caps>       set capability bounding set\n",
            " --ruid <uid|user>           set real uid\n",
            " --euid <uid|user>           set effective uid\n",
            " --rgid <gid|group>          set real gid\n",
            " --egid <gid|group>          set effective gid\n",
            " --reuid <uid|user>          set real and effective uid\n",
            " --regid <gid|group>         set real and effective gid\n",
            " --clear-groups              clear supplementary groups\n",
            " --keep-groups               keep supplementary groups\n",
            " --init-groups               initialize supplementary groups\n",
            " --list-caps                 list all known capabilities\n",
            " --groups <group>[,...]      set supplementary group(s) by GID or name\n",
            " --securebits <bits>         set securebits\n",
            " --pdeathsig keep|clear|<signame>\n",
            "                             set or clear parent death signal\n",
            " --ptracer <pid>|any|none    allow ptracing from the given process\n",
            " --selinux-label <label>     set SELinux label\n",
            " --apparmor-profile <pr>     set AppArmor profile\n",
            " --landlock-access <access>  add Landlock access\n",
            " --landlock-rule <rule>      add Landlock rule\n",
            " --seccomp-filter <file>     load seccomp filter from file\n",
            " --reset-env                 clear all environment and initialize\n",
            "                               HOME, SHELL, USER, LOGNAME and PATH\n\n",
            " -h, --help                  display this help\n",
            " -V, --version               display version\n\n",
            "Arguments:\n",
            " <access> is a landlock access; syntax is fs[:<right>, ...>]\n",
            " <rule> is a landlock rule; syntax is <type>:<right>:<argument>\n\n",
            " available landlock rule types are:\n",
            "  path-beneath - filesystem based rule; <argument> is a path\n\n",
            " available landlock filesystems rights are:\n",
            "       execute - execute a file\n",
            "    write-file - open a file with write access\n",
            "     read-file - open a file with read access\n",
            "      read-dir - open a directory or list its content\n",
            "    remove-dir - remove an empty directory or rename one\n",
            "   remove-file - unlink (or rename) a file\n",
            "     make-char - create (or rename or link) a character device\n",
            "      make-dir - create (or rename) a directory\n",
            "      make-reg - create (or rename or link) a regular file\n",
            "     make-sock - create (or rename or link) a UNIX domain socket\n",
            "     make-fifo - create (or rename or link) a named pipe\n",
            "    make-block - create (or rename or link) a block device\n",
            "      make-sym - create (or rename or link) a symbolic link\n",
            "         refer - link or rename a file from or to a different directory\n",
            "      truncate - truncate a file with truncate(2)\n\n",
            "This tool can be dangerous.  Read the manpage, and be careful.\n",
            "For more details see setpriv(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn cap_last(sys: &dyn Sys) -> u32 {
    if let Ok(raw) = sys.read_file(b"/proc/sys/kernel/cap_last_cap") {
        let s = core::str::from_utf8(&raw).unwrap_or("").trim();
        if let Ok(n) = s.parse::<u32>() {
            return n.min((CAP_NAMES.len() - 1) as u32);
        }
    }
    40
}

fn has_cap_word(words: &[u32; 2], cap: u32) -> bool {
    let idx = cap_word_index(cap) as usize;
    let mask = cap_bit_mask(cap);
    idx < 2 && (words[idx] & mask) != 0
}

fn set_cap_word(words: &mut [u32; 2], cap: u32, add: bool) {
    let idx = cap_word_index(cap) as usize;
    let mask = cap_bit_mask(cap);
    if idx < 2 {
        if add {
            words[idx] |= mask;
        } else {
            words[idx] &= !mask;
        }
    }
}

fn parse_cap_ops(program_name: &[u8], arg: &[u8], max_cap: u32) -> Result<Vec<(bool, u32)>, Vec<u8>> {
    let mut ops = Vec::new();
    for part in arg.split(|&b| b == b',') {
        let add = match part.first() {
            Some(b'+') => true,
            Some(b'-') => false,
            _ => return Err(format_ul_warnx(program_name, b"bad capability string")),
        };
        let rest = &part[1..];
        if rest == b"all" {
            for c in 0..=max_cap {
                ops.push((add, c));
            }
        } else if let Some(pos) = CAP_NAMES.iter().position(|n| n.as_bytes() == rest) {
            ops.push((add, pos as u32));
        } else if let Some(num_s) = rest.strip_prefix(b"cap_") {
            if let Ok(c) = core::str::from_utf8(num_s).unwrap_or("").parse::<u32>() {
                if c <= max_cap {
                    ops.push((add, c));
                    continue;
                }
            }
            let msg = format!("unknown capability \"{}\"", core::str::from_utf8(rest).unwrap_or(""));
            return Err(format_ul_warnx(program_name, msg.as_bytes()));
        } else {
            let msg = format!("unknown capability \"{}\"", core::str::from_utf8(rest).unwrap_or(""));
            return Err(format_ul_warnx(program_name, msg.as_bytes()));
        }
    }
    Ok(ops)
}

fn resolve_uid(sys: &dyn Sys, s: &[u8]) -> Option<u32> {
    if let Ok(txt) = core::str::from_utf8(s) {
        if let Ok(v) = txt.parse::<u32>() {
            return Some(v);
        }
    }
    if let Ok(pw) = sys.read_file(b"/etc/passwd") {
        return lookup_passwd_by_name(&pw, s).map(|r| r.uid);
    }
    None
}

fn resolve_gid(sys: &dyn Sys, s: &[u8]) -> Option<u32> {
    if let Ok(txt) = core::str::from_utf8(s) {
        if let Ok(v) = txt.parse::<u32>() {
            return Some(v);
        }
    }
    if let Ok(gr) = sys.read_file(b"/etc/group") {
        return lookup_group_by_name(&gr, s);
    }
    None
}

fn sig_name_upper(sig: i32) -> Option<&'static str> {
    match sig {
        1 => Some("HUP"),
        2 => Some("INT"),
        3 => Some("QUIT"),
        6 => Some("ABRT"),
        9 => Some("KILL"),
        10 => Some("USR1"),
        12 => Some("USR2"),
        13 => Some("PIPE"),
        14 => Some("ALRM"),
        15 => Some("TERM"),
        _ => None,
    }
}

fn do_dump(sys: &mut dyn Sys, dumplevel: u32) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok((ru, eu, su)) = sys.getresuid_ids() {
        out.extend_from_slice(format!("uid: {ru}\neuid: {eu}\n").as_bytes());
        if dumplevel >= 3 {
            out.extend_from_slice(format!("suid: {su}\n").as_bytes());
        }
    }
    if let Ok((rg, eg, sg)) = sys.getresgid_ids() {
        out.extend_from_slice(format!("gid: {rg}\negid: {eg}\n").as_bytes());
        if dumplevel >= 3 {
            out.extend_from_slice(format!("sgid: {sg}\n").as_bytes());
        }
    }

    out.extend_from_slice(b"Supplementary groups: ");
    match sys.getgroups() {
        Ok(grps) if grps.is_empty() => out.extend_from_slice(b"[none]\n"),
        Ok(grps) => {
            for (i, g) in grps.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(format!("{g}").as_bytes());
            }
            out.push(b'\n');
        }
        Err(_) => out.extend_from_slice(b"[none]\n"),
    }

    if let Ok(nnp) = sys.prctl_op(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) {
        out.extend_from_slice(format!("no_new_privs: {nnp}\n").as_bytes());
    }

    let max_c = cap_last(sys);
    let caps = sys.capget_v3(0).unwrap_or([(0, 0, 0), (0, 0, 0)]);
    let eff = [caps[0].0, caps[1].0];
    let perm = [caps[0].1, caps[1].1];
    let inh = [caps[0].2, caps[1].2];

    let fmt_mask = |words: &[u32; 2]| -> Vec<u8> {
        let mut s = Vec::new();
        let mut first = true;
        for c in 0..=max_c {
            if has_cap_word(words, c) {
                if !first {
                    s.push(b',');
                }
                first = false;
                if let Some(name) = CAP_NAMES.get(c as usize) {
                    s.extend_from_slice(name.as_bytes());
                }
            }
        }
        if first {
            s.extend_from_slice(b"[none]");
        }
        s
    };

    if dumplevel >= 2 {
        out.extend_from_slice(b"Effective capabilities: ");
        out.extend_from_slice(&fmt_mask(&eff));
        out.push(b'\n');
        out.extend_from_slice(b"Permitted capabilities: ");
        out.extend_from_slice(&fmt_mask(&perm));
        out.push(b'\n');
    }

    out.extend_from_slice(b"Inheritable capabilities: ");
    out.extend_from_slice(&fmt_mask(&inh));
    out.push(b'\n');

    out.extend_from_slice(b"Ambient capabilities: ");
    let mut amb_s = Vec::new();
    let mut unsupported = false;
    let mut first = true;
    for c in 0..=max_c {
        match sys.prctl_op(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, u64::from(c), 0, 0) {
            Ok(1) => {
                if !first {
                    amb_s.push(b',');
                }
                first = false;
                if let Some(name) = CAP_NAMES.get(c as usize) {
                    amb_s.extend_from_slice(name.as_bytes());
                }
            }
            Err(_) if c == 0 => {
                unsupported = true;
                break;
            }
            _ => {}
        }
    }
    if unsupported {
        out.extend_from_slice(b"[unsupported]\n");
    } else if first {
        out.extend_from_slice(b"[none]\n");
    } else {
        out.extend_from_slice(&amb_s);
        out.push(b'\n');
    }

    out.extend_from_slice(b"Capability bounding set: ");
    let mut bnd_first = true;
    for c in 0..=max_c {
        if sys.prctl_op(PR_CAPBSET_READ, u64::from(c), 0, 0, 0) == Ok(1) {
            if !bnd_first {
                out.push(b',');
            }
            bnd_first = false;
            if let Some(name) = CAP_NAMES.get(c as usize) {
                out.extend_from_slice(name.as_bytes());
            }
        }
    }
    if bnd_first {
        out.extend_from_slice(b"[none]");
    }
    out.push(b'\n');

    out.extend_from_slice(b"Securebits: ");
    if let Ok(mut sb) = sys.prctl_op(PR_GET_SECUREBITS, 0, 0, 0, 0) {
        sb &= !SECBIT_KEEP_CAPS;
        let mut sfirst = true;
        for (bit, name) in [
            (SECBIT_NOROOT, b"noroot".as_slice()),
            (SECBIT_NOROOT_LOCKED, b"noroot_locked".as_slice()),
            (SECBIT_NO_SETUID_FIXUP, b"no_setuid_fixup".as_slice()),
            (SECBIT_NO_SETUID_FIXUP_LOCKED, b"no_setuid_fixup_locked".as_slice()),
            (SECBIT_KEEP_CAPS_LOCKED, b"keep_caps_locked".as_slice()),
        ] {
            if (sb & bit) != 0 {
                if !sfirst {
                    out.push(b',');
                }
                sfirst = false;
                out.extend_from_slice(name);
                sb &= !bit;
            }
        }
        if sb != 0 {
            if !sfirst {
                out.push(b',');
            }
            sfirst = false;
            out.extend_from_slice(format!("0x{:x}", sb as u32).as_bytes());
        }
        if sfirst {
            out.extend_from_slice(b"[none]");
        }
        out.push(b'\n');
    } else {
        out.extend_from_slice(b"[none]\n");
    }

    out.extend_from_slice(b"Parent death signal: ");
    match sys.prctl_get_pdeathsig() {
        Ok(sig) if sig > 0 => {
            if let Some(name) = sig_name_upper(sig) {
                out.extend_from_slice(name.as_bytes());
            } else {
                out.extend_from_slice(format!("{sig}").as_bytes());
            }
            out.push(b'\n');
        }
        _ => out.extend_from_slice(b"[none]\n"),
    }

    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_NNP: i32 = 256;
    const OPT_AMB: i32 = 257;
    const OPT_INH: i32 = 258;
    const OPT_BND: i32 = 259;
    const OPT_RUID: i32 = 260;
    const OPT_EUID: i32 = 261;
    const OPT_RGID: i32 = 262;
    const OPT_EGID: i32 = 263;
    const OPT_REUID: i32 = 264;
    const OPT_REGID: i32 = 265;
    const OPT_CLR_GRP: i32 = 266;
    const OPT_KEEP_GRP: i32 = 267;
    const OPT_INIT_GRP: i32 = 268;
    const OPT_LIST_CAPS: i32 = 269;
    const OPT_GROUPS: i32 = 270;
    const OPT_SECBITS: i32 = 271;
    const OPT_PDEATH: i32 = 272;
    const OPT_PTRACER: i32 = 273;
    const OPT_RESET_ENV: i32 = 274;
    const OPT_SELINUX: i32 = 275;
    const OPT_APPARMOR: i32 = 276;
    const OPT_LAND_ACC: i32 = 277;
    const OPT_LAND_RULE: i32 = 278;
    const OPT_SECCOMP: i32 = 279;

    let specs = [
        OptSpec { long: "dump", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "nnp", short: None, arg_kind: OptArgKind::None, val: OPT_NNP },
        OptSpec { long: "no-new-privs", short: None, arg_kind: OptArgKind::None, val: OPT_NNP },
        OptSpec { long: "ambient-caps", short: None, arg_kind: OptArgKind::Required, val: OPT_AMB },
        OptSpec { long: "inh-caps", short: None, arg_kind: OptArgKind::Required, val: OPT_INH },
        OptSpec { long: "bounding-set", short: None, arg_kind: OptArgKind::Required, val: OPT_BND },
        OptSpec { long: "ruid", short: None, arg_kind: OptArgKind::Required, val: OPT_RUID },
        OptSpec { long: "euid", short: None, arg_kind: OptArgKind::Required, val: OPT_EUID },
        OptSpec { long: "rgid", short: None, arg_kind: OptArgKind::Required, val: OPT_RGID },
        OptSpec { long: "egid", short: None, arg_kind: OptArgKind::Required, val: OPT_EGID },
        OptSpec { long: "reuid", short: None, arg_kind: OptArgKind::Required, val: OPT_REUID },
        OptSpec { long: "regid", short: None, arg_kind: OptArgKind::Required, val: OPT_REGID },
        OptSpec { long: "clear-groups", short: None, arg_kind: OptArgKind::None, val: OPT_CLR_GRP },
        OptSpec { long: "keep-groups", short: None, arg_kind: OptArgKind::None, val: OPT_KEEP_GRP },
        OptSpec { long: "init-groups", short: None, arg_kind: OptArgKind::None, val: OPT_INIT_GRP },
        OptSpec { long: "list-caps", short: None, arg_kind: OptArgKind::None, val: OPT_LIST_CAPS },
        OptSpec { long: "groups", short: None, arg_kind: OptArgKind::Required, val: OPT_GROUPS },
        OptSpec { long: "securebits", short: None, arg_kind: OptArgKind::Required, val: OPT_SECBITS },
        OptSpec { long: "pdeathsig", short: None, arg_kind: OptArgKind::Required, val: OPT_PDEATH },
        OptSpec { long: "ptracer", short: None, arg_kind: OptArgKind::Required, val: OPT_PTRACER },
        OptSpec { long: "selinux-label", short: None, arg_kind: OptArgKind::Required, val: OPT_SELINUX },
        OptSpec { long: "apparmor-profile", short: None, arg_kind: OptArgKind::Required, val: OPT_APPARMOR },
        OptSpec { long: "landlock-access", short: None, arg_kind: OptArgKind::Required, val: OPT_LAND_ACC },
        OptSpec { long: "landlock-rule", short: None, arg_kind: OptArgKind::Required, val: OPT_LAND_RULE },
        OptSpec { long: "seccomp-filter", short: None, arg_kind: OptArgKind::Required, val: OPT_SECCOMP },
        OptSpec { long: "reset-env", short: None, arg_kind: OptArgKind::None, val: OPT_RESET_ENV },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &specs,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut dumplevel = 0u32;
    let mut nnp = false;
    let mut list_caps = false;
    let mut inh_ops: Vec<(bool, u32)> = Vec::new();
    let mut bnd_ops: Vec<(bool, u32)> = Vec::new();
    let mut amb_ops: Vec<(bool, u32)> = Vec::new();
    let mut have_inh = false;
    let mut have_bnd = false;
    let mut have_amb = false;
    let mut ruid: Option<u32> = None;
    let mut euid: Option<u32> = None;
    let mut rgid: Option<u32> = None;
    let mut egid: Option<u32> = None;
    let mut clear_groups = false;
    let mut keep_groups = false;
    let mut init_groups = false;
    let mut new_groups: Option<Vec<u32>> = None;
    let mut pdeathsig: Option<i32> = None;
    let mut securebits: Option<i32> = None;
    let mut selinux_label: Option<Vec<u8>> = None;
    let mut apparmor_profile: Option<Vec<u8>> = None;
    let mut reset_env = false;
    let mut landlock_fs: u64 = 0;
    let mut landlock_rules: Vec<(i32, u64)> = Vec::new();
    let mut seccomp_filter: Option<Vec<u8>> = None;

    const LANDLOCK_FS_TABLE: [(u64, &str); 16] = [
        (1 << 0, "execute"),
        (1 << 1, "write-file"),
        (1 << 2, "read-file"),
        (1 << 3, "read-dir"),
        (1 << 4, "remove-dir"),
        (1 << 5, "remove-file"),
        (1 << 6, "make-char"),
        (1 << 7, "make-dir"),
        (1 << 8, "make-reg"),
        (1 << 9, "make-sock"),
        (1 << 10, "make-fifo"),
        (1 << 11, "make-block"),
        (1 << 12, "make-sym"),
        (1 << 13, "refer"),
        (1 << 14, "truncate"),
        (1 << 15, "ioctl-dev"),
    ];
    let parse_landlock_fs_access = |list: &[u8]| -> Result<u64, Vec<u8>> {
        if list.is_empty() {
            return Ok(0xffff);
        }
        let mut mask = 0u64;
        for tok in list.split(|&b| b == b',') {
            if tok.is_empty() {
                return Err(format_ul_warnx(
                    program_name,
                    format!("could not parse landlock fs access: {}", core::str::from_utf8(list).unwrap_or("")).as_bytes(),
                ));
            }
            let matches: Vec<u64> = LANDLOCK_FS_TABLE
                .iter()
                .filter(|&&(_, name)| name.as_bytes().starts_with(tok))
                .map(|&(bit, _)| bit)
                .collect();
            let exact = LANDLOCK_FS_TABLE
                .iter()
                .find(|&&(_, name)| name.as_bytes() == tok)
                .map(|&(bit, _)| bit);
            let bit = if let Some(b) = exact {
                b
            } else if matches.len() == 1 {
                matches[0]
            } else {
                return Err(format_ul_warnx(
                    program_name,
                    format!("could not parse landlock fs access: {}", core::str::from_utf8(list).unwrap_or("")).as_bytes(),
                ));
            };
            mask |= bit;
        }
        Ok(mask)
    };

    let max_cap = cap_last(sys);

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let msg = usage(program_name);
                return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let v = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &v, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => {
                let v = *val;
                if v == b'h' as i32 {
                    let msg = usage(program_name);
                    return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'V' as i32 {
                    let vmsg = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &vmsg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'd' as i32 {
                    dumplevel += 1;
                } else if v == OPT_LIST_CAPS {
                    list_caps = true;
                } else if v == OPT_NNP {
                    nnp = true;
                } else if v == OPT_INH {
                    have_inh = true;
                    match parse_cap_ops(program_name, arg.as_deref().unwrap_or(b""), max_cap) {
                        Ok(ops) => inh_ops.extend(ops),
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == OPT_BND {
                    have_bnd = true;
                    match parse_cap_ops(program_name, arg.as_deref().unwrap_or(b""), max_cap) {
                        Ok(ops) => bnd_ops.extend(ops),
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == OPT_AMB {
                    have_amb = true;
                    match parse_cap_ops(program_name, arg.as_deref().unwrap_or(b""), max_cap) {
                        Ok(ops) => amb_ops.extend(ops),
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == OPT_RUID || v == OPT_EUID || v == OPT_REUID {
                    let s = arg.as_deref().unwrap_or(b"");
                    let Some(id) = resolve_uid(sys, s) else {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"Invalid uid"));
                        return 1;
                    };
                    if v == OPT_RUID || v == OPT_REUID {
                        ruid = Some(id);
                    }
                    if v == OPT_EUID || v == OPT_REUID {
                        euid = Some(id);
                    }
                } else if v == OPT_RGID || v == OPT_EGID || v == OPT_REGID {
                    let s = arg.as_deref().unwrap_or(b"");
                    let Some(id) = resolve_gid(sys, s) else {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"Invalid gid"));
                        return 1;
                    };
                    if v == OPT_RGID || v == OPT_REGID {
                        rgid = Some(id);
                    }
                    if v == OPT_EGID || v == OPT_REGID {
                        egid = Some(id);
                    }
                } else if v == OPT_CLR_GRP {
                    clear_groups = true;
                } else if v == OPT_KEEP_GRP {
                    keep_groups = true;
                } else if v == OPT_INIT_GRP {
                    init_groups = true;
                } else if v == OPT_SELINUX {
                    selinux_label = Some(arg.as_deref().unwrap_or(b"").to_vec());
                } else if v == OPT_APPARMOR {
                    apparmor_profile = Some(arg.as_deref().unwrap_or(b"").to_vec());
                } else if v == OPT_GROUPS {
                    let mut gs = Vec::new();
                    for part in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        let Some(g) = resolve_gid(sys, part) else {
                            emit_stderr(sys, &format_ul_warnx(program_name, b"Invalid supplementary group id"));
                            return 1;
                        };
                        gs.push(g);
                    }
                    new_groups = Some(gs);
                } else if v == OPT_PDEATH {
                    let s = arg.as_deref().unwrap_or(b"");
                    if s == b"clear" {
                        pdeathsig = Some(0);
                    } else if s == b"keep" {
                        pdeathsig = sys.prctl_get_pdeathsig().ok();
                    } else if let Some(sig) = operand2sig(s) {
                        pdeathsig = Some(sig);
                    } else {
                        let msg = format!("unknown signal: {}", core::str::from_utf8(s).unwrap_or(""));
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        return 1;
                    }
                } else if v == OPT_PTRACER {
                    let s = arg.as_deref().unwrap_or(b"");
                    if s != b"any" && s != b"none" {
                        if let Err(m) = parse_ul_pid_or_err(program_name, s, b"invalid PID argument") {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == OPT_SECBITS {
                    let mut cur = sys.prctl_op(PR_GET_SECUREBITS, 0, 0, 0, 0).unwrap_or(0);
                    for part in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        let add = match part.first() {
                            Some(b'+') => true,
                            Some(b'-') => false,
                            _ => {
                                emit_stderr(sys, &format_ul_warnx(program_name, b"bad securebits string"));
                                return 1;
                            }
                        };
                        let name = &part[1..];
                        let bit = match name {
                            b"noroot" => SECBIT_NOROOT,
                            b"noroot_locked" => SECBIT_NOROOT_LOCKED,
                            b"no_setuid_fixup" => SECBIT_NO_SETUID_FIXUP,
                            b"no_setuid_fixup_locked" => SECBIT_NO_SETUID_FIXUP_LOCKED,
                            b"keep_caps_locked" => SECBIT_KEEP_CAPS_LOCKED,
                            b"keep_caps" => {
                                emit_stderr(sys, &format_ul_warnx(program_name, b"adjusting keep_caps does not make sense"));
                                return 1;
                            }
                            b"all" if !add => {
                                cur = 0;
                                continue;
                            }
                            _ => {
                                emit_stderr(sys, &format_ul_warnx(program_name, b"unrecognized securebit"));
                                return 1;
                            }
                        };
                        if add { cur |= bit; } else { cur &= !bit; }
                    }
                    securebits = Some(cur | SECBIT_KEEP_CAPS);
                } else if v == OPT_LAND_ACC {
                    let s = arg.as_deref().unwrap_or(b"");
                    if s == b"fs" {
                        landlock_fs |= 0xffff;
                    } else if let Some(rest) = s.strip_prefix(b"fs:") {
                        match parse_landlock_fs_access(rest) {
                            Ok(m) => landlock_fs |= m,
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    } else {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                format!("invalid landlock access: {}", core::str::from_utf8(s).unwrap_or("")).as_bytes(),
                            ),
                        );
                        return 1;
                    }
                } else if v == OPT_LAND_RULE {
                    let s = arg.as_deref().unwrap_or(b"");
                    let Some(rest) = s.strip_prefix(b"path-beneath:") else {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                format!("invalid landlock rule: {}", core::str::from_utf8(s).unwrap_or("")).as_bytes(),
                            ),
                        );
                        return 1;
                    };
                    let Some(colon) = rest.iter().position(|&b| b == b':') else {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                format!("invalid landlock rule: {}", core::str::from_utf8(s).unwrap_or("")).as_bytes(),
                            ),
                        );
                        return 1;
                    };
                    let acc_s = &rest[..colon];
                    let path_s = &rest[colon + 1..];
                    let allowed = match parse_landlock_fs_access(acc_s) {
                        Ok(m) => m,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    };
                    let pfd = match sys.open_path_cloexec(path_s) {
                        Ok(fd) => fd,
                        Err(e) => {
                            let msg = format!(
                                "could not open file for landlock: {}",
                                core::str::from_utf8(path_s).unwrap_or("")
                            );
                            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), e));
                            return 1;
                        }
                    };
                    landlock_rules.push((pfd, allowed));
                } else if v == OPT_SECCOMP {
                    if seccomp_filter.is_some() {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"duplicate --seccomp-filter option"));
                        return 1;
                    }
                    seccomp_filter = Some(arg.as_deref().unwrap_or(b"").to_vec());
                } else if v == OPT_RESET_ENV {
                    reset_env = true;
                }
            }
        }
    }

    if list_caps {
        let mut out = Vec::new();
        for c in 0..=max_cap {
            if let Some(name) = CAP_NAMES.get(c as usize) {
                out.extend_from_slice(name.as_bytes());
                out.push(b'\n');
            }
        }
        return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
    }

    if dumplevel > 0 {
        let out = do_dump(sys, dumplevel);
        return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
    }

    let Some(prog) = parsed.operands.first() else {
        let mut msg = format_ul_warnx(program_name, b"no program specified");
        msg.extend_from_slice(&format_ul_try_help(program_name));
        emit_stderr(sys, &msg);
        return 1;
    };

    if selinux_label.is_some() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"SELinux labels are not supported"));
        return SETPRIV_EXIT_PRIVERR;
    }
    if apparmor_profile.is_some() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"AppArmor profiles are not supported"));
        return SETPRIV_EXIT_PRIVERR;
    }
    let group_modes = (clear_groups as u8) + (keep_groups as u8) + (init_groups as u8) + (new_groups.is_some() as u8);
    if group_modes > 1 {
        emit_stderr(
            sys,
            &format_ul_warnx(
                program_name,
                b"group options --clear-groups, --keep-groups, --init-groups, and --groups are mutually exclusive",
            ),
        );
        return 1;
    }

    if nnp {
        if let Err(e) = sys.prctl_op(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) {
            emit_stderr(sys, &format_ul_warn(program_name, b"disallow granting new privileges failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    if have_bnd {
        for (add, cap) in bnd_ops {
            if !add {
                if let Err(e) = sys.prctl_op(PR_CAPBSET_DROP, u64::from(cap), 0, 0, 0) {
                    emit_stderr(sys, &format_ul_warn(program_name, b"drop bounding capability failed", e));
                    return SETPRIV_EXIT_PRIVERR;
                }
            }
        }
    }

    if let Some(sb) = securebits {
        if let Err(e) = sys.prctl_op(PR_SET_SECUREBITS, sb as u64, 0, 0, 0) {
            emit_stderr(sys, &format_ul_warn(program_name, b"set securebits failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    if let Some(sig) = pdeathsig {
        if let Err(e) = sys.prctl_op(PR_SET_PDEATHSIG, sig as u64, 0, 0, 0) {
            emit_stderr(sys, &format_ul_warn(program_name, b"set parent death signal failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    let have_uid = ruid.is_some() || euid.is_some();
    if have_uid && sys.prctl_op(PR_GET_KEEPCAPS, 0, 0, 0, 0) == Ok(0) {
        if let Err(e) = sys.prctl_op(PR_SET_KEEPCAPS, 1, 0, 0, 0) {
            emit_stderr(sys, &format_ul_warn(program_name, b"set keepcaps failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    if !landlock_rules.is_empty() && landlock_fs == 0 {
        for (pfd, _) in landlock_rules {
            let _ = sys.close_fd(pfd);
        }
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"--landlock-rule requires --landlock-access"),
        );
        return SETPRIV_EXIT_PRIVERR;
    }

    if clear_groups {
        if let Err(e) = sys.setgroups(&[]) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgroups failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    } else if let Some(ref gs) = new_groups {
        if let Err(e) = sys.setgroups(gs) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgroups failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    } else if init_groups {
        let target_uid = ruid.or(euid).unwrap_or_else(|| sys.getuid());
        let Some((uname, pw_gid, _, _)) = crate::shadow::lookup_passwd_uid_entry(sys, None, target_uid) else {
            emit_stderr(sys, &format_ul_warnx(program_name, b"cannot resolve target user for --init-groups"));
            return SETPRIV_EXIT_PRIVERR;
        };
        let eff_gid = rgid.or(egid).unwrap_or(pw_gid);
        let Ok(gs) = crate::shadow::collect_user_supp_gids(sys, None, &uname, eff_gid) else {
            emit_stderr(sys, &format_ul_warnx(program_name, b"cannot collect groups for --init-groups"));
            return SETPRIV_EXIT_PRIVERR;
        };
        if let Err(e) = sys.setgroups(&gs) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgroups failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    } else if !keep_groups && (ruid.is_some() || euid.is_some() || rgid.is_some() || egid.is_some()) && sys.geteuid() == 0 {
        if let Err(e) = sys.setgroups(&[]) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgroups failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    if rgid.is_some() || egid.is_some() {
        let (cur_r, cur_e, _) = match sys.getresgid_ids() {
            Ok(v) => v,
            Err(e) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"getresgid failed", e));
                return SETPRIV_EXIT_PRIVERR;
            }
        };
        let nr = rgid.unwrap_or(cur_r);
        let ne = egid.unwrap_or(cur_e);
        if let Err(e) = sys.setresgid_ids(nr, ne, ne) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setresgid failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    if ruid.is_some() || euid.is_some() {
        let (cur_r, cur_e, _) = match sys.getresuid_ids() {
            Ok(v) => v,
            Err(e) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"getresuid failed", e));
                return SETPRIV_EXIT_PRIVERR;
            }
        };
        let nr = ruid.unwrap_or(cur_r);
        let ne = euid.unwrap_or(cur_e);
        if let Err(e) = sys.setresuid_ids(nr, ne, ne) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setresuid failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    if have_inh {
        let mut caps = match sys.capget_v3(0) {
            Ok(c) => c,
            Err(e) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"get capabilities failed", e));
                return SETPRIV_EXIT_PRIVERR;
            }
        };
        let mut inh = [caps[0].2, caps[1].2];
        for (add, cap) in inh_ops {
            set_cap_word(&mut inh, cap, add);
        }
        caps[0].2 = inh[0];
        caps[1].2 = inh[1];
        if let Err(e) = sys.capset_v3(caps) {
            emit_stderr(sys, &format_ul_warn(program_name, b"apply capabilities failed", e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    if have_amb {
        for (add, cap) in amb_ops {
            let sub = if add { PR_CAP_AMBIENT_RAISE } else { PR_CAP_AMBIENT_LOWER };
            if let Err(e) = sys.prctl_op(PR_CAP_AMBIENT, sub, u64::from(cap), 0, 0) {
                emit_stderr(sys, &format_ul_warn(program_name, b"apply capabilities failed", e));
                return SETPRIV_EXIT_PRIVERR;
            }
        }
    }

    // Apply Landlock BEFORE seccomp so seccomp cannot block landlock syscalls.
    if landlock_fs != 0 {
        let lres = sys.landlock_apply(landlock_fs, &landlock_rules);
        for (pfd, _) in landlock_rules {
            let _ = sys.close_fd(pfd);
        }
        if let Err((m, e)) = lres {
            emit_stderr(sys, &format_ul_warn(program_name, m, e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    if let Some(ref sf) = seccomp_filter {
        let bytes = match sys.read_file(sf) {
            Ok(d) => d,
            Err(e) => {
                let msg = format!("cannot open {}", core::str::from_utf8(sf).unwrap_or(""));
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), e));
                return SETPRIV_EXIT_PRIVERR;
            }
        };
        if bytes.is_empty() || bytes.len() % 8 != 0 || bytes.len() / 8 > 4096 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"invalid seccomp filter size"));
            return SETPRIV_EXIT_PRIVERR;
        }
        if let Err((m, e)) = sys.seccomp_apply_filter(&bytes) {
            emit_stderr(sys, &format_ul_warn(program_name, m, e));
            return SETPRIV_EXIT_PRIVERR;
        }
    }

    let argv: Vec<&[u8]> = parsed.operands.clone();
    let errno = if reset_env {
        let env_exact = [
            (b"SHELL".as_slice(), b"/bin/sh".as_slice()),
            (b"PATH".as_slice(), b"/bin:/usr/bin".as_slice()),
        ];
        sys.execvp_env_full(prog, &argv, &env_exact, &[], &[], &[])
    } else {
        sys.execvp(prog, &argv)
    };
    let (status, msg) = format_ul_errexec(program_name, prog, errno);
    emit_stderr(sys, &msg);
    status
}
