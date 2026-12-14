// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux VFS file capabilities, single-file verified writes.
use super::*;
use rustbox_sys::primitives::AttrOp;
pub(super) const CAP_NAMES: [&str; 41] = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
];
pub(super) fn drop_privs(sys: &Sys, args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'd', b"dump"),
            (128, b"list-caps"),
            (129, b"reuid"),
            (130, b"regid"),
            (131, b"clear-groups"),
            (132, b"no-new-privs"),
            (133, b"nnp"),
        ],
        true,
        &[129, 130],
    )?;
    if p.info(b"setpriv --dump|--list-caps | [--no-new-privs] [--reuid UID --regid GID --clear-groups] COMMAND...\n")?{return Ok(())}
    if p.flags == [128] && p.operands.is_empty() {
        stream::confine(&[])?;
        for name in CAP_NAMES {
            write_fd(1, name.as_bytes())?;
            write_fd(1, b"\n")?
        }
        return Ok(());
    }
    if p.flags == [b'd'] && p.operands.is_empty() {
        let s = sys
            .env_file(b"/proc/self/status")
            .map_err(|_| "cannot read process status")?;
        stream::confine(&[])?;
        for row in s.split(|&b| b == 10) {
            if [
                b"Uid:".as_slice(),
                b"Gid:",
                b"Groups:",
                b"Cap",
                b"NoNewPrivs:",
            ]
            .iter()
            .any(|key| row.starts_with(key))
            {
                write_fd(1, row)?;
                write_fd(1, b"\n")?
            }
        }
        return Ok(());
    }
    if p.operands.is_empty() || p.flags.iter().any(|&flag| matches!(flag, b'd' | 128)) {
        return Err("invalid setpriv invocation".into());
    }
    let (mut uid, mut gid) = (None, None);
    for (key, arg) in p.values {
        let id = system::positive(arg)?;
        if id == u32::MAX
            || (if key == 129 { &mut uid } else { &mut gid })
                .replace(id)
                .is_some()
        {
            return Err("expected distinct non-root ID options".into());
        }
    }
    let clear = p.flags.contains(&131);
    if (uid.is_some() || gid.is_some())
        && (!clear || uid.is_none() || gid.is_none() || sys.getuid() != 0)
    {
        return Err("ID changes require root, --reuid, --regid and --clear-groups".into());
    }
    // Startup already required PR_SET_NO_NEW_PRIVS.
    if clear {
        sys.setgroups(&[]).map_err(|_| "cannot clear groups")?
    }
    if let (Some(u), Some(g)) = (uid, gid) {
        sys.setgid(g)
            .and_then(|_| sys.setuid(u))
            .map_err(|_| "cannot drop identity")?;
        sys.drop_exec_caps()?;
    }
    execute(sys, &p.operands)
}

const ATTR: &[u8] = b"security.capability";
const REV2: u32 = 2 << 24;
const REV3: u32 = 3 << 24;

#[derive(Default, PartialEq)]
struct Caps {
    permitted: u64,
    inheritable: u64,
    effective: bool,
    root: u32,
}

impl Caps {
    fn decode(raw: &[u8]) -> Result<Self, String> {
        let mut chunks = raw.chunks_exact(4);
        let mut word = || {
            chunks
                .next()
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .ok_or("short capability attribute")
        };
        let magic = word()?;
        let rev = magic & !1;
        if !matches!((rev, raw.len()), (REV2, 20) | (REV3, 24)) {
            return Err("unsupported file capability version".into());
        }
        let [p, i, ph, ih] = [word()?, word()?, word()?, word()?].map(u64::from);
        let val = Self {
            permitted: p | (ph << 32),
            inheritable: i | (ih << 32),
            effective: magic & 1 != 0,
            root: if rev == REV3 { word()? } else { 0 },
        };
        if (val.permitted | val.inheritable) >> CAP_NAMES.len() != 0 {
            return Err("unsupported capability".into());
        }
        Ok(val)
    }
    fn encode(&self) -> [u8; 20] {
        let mut bytes = [0; 20];
        let words = [
            REV2 | u32::from(self.effective),
            self.permitted as u32,
            self.inheritable as u32,
            (self.permitted >> 32) as u32,
            (self.inheritable >> 32) as u32,
        ];
        for (dest, n) in bytes.chunks_exact_mut(4).zip(words) {
            dest.copy_from_slice(&n.to_le_bytes())
        }
        bytes
    }
    fn parse(spec: &[u8]) -> Result<Self, String> {
        let mut out = Self::default();
        if spec == b"=" {
            return Ok(out);
        }
        let mut seen = 0;
        for clause in spec.split(|&b| b == b' ') {
            let mut parts = clause.splitn(2, |&b| b == b'=' || b == b'+');
            let names = parts.next().unwrap();
            let flags = parts.next().ok_or("expected capability=flags")?;
            if !flags.iter().all(|c| b"eip".contains(c)) || !flags.iter().any(|c| b"ip".contains(c))
            {
                return Err("expected permitted or inheritable file flags".into());
            }
            let effective = flags.contains(&b'e');
            if seen != 0 && out.effective != effective {
                return Err("file effective flag applies to all sets".into());
            }
            out.effective = effective;
            for name in names.split(|&b| b == b',') {
                let name = name.strip_prefix(b"cap_").ok_or("expected cap_NAME")?;
                let n = CAP_NAMES
                    .iter()
                    .position(|k| k.as_bytes() == name)
                    .ok_or("unknown capability")?;
                let bit = 1u64 << n;
                if seen & bit != 0 {
                    return Err("repeated capability".into());
                }
                seen |= bit;
                if flags.contains(&b'p') {
                    out.permitted |= bit
                }
                if flags.contains(&b'i') {
                    out.inheritable |= bit
                }
            }
        }
        Ok(out)
    }
    fn show(&self) -> String {
        let mut s = String::new();
        for (k, &name) in CAP_NAMES.iter().enumerate() {
            let bit = 1u64 << k;
            if (self.permitted | self.inheritable) & bit == 0 {
                continue;
            }
            if !s.is_empty() {
                s.push(' ')
            }
            s.push_str("cap_");
            s.push_str(name);
            s.push('=');
            if self.effective {
                s.push('e')
            }
            if self.inheritable & bit != 0 {
                s.push('i')
            }
            if self.permitted & bit != 0 {
                s.push('p')
            }
        }
        if s.is_empty() {
            s.push('=')
        }
        s
    }
}

pub(super) fn caps(mut sys: Sys, set: bool, args: &[&[u8]]) -> Result<(), String> {
    let p = options(args, &[(b'v', b""), (b'r', b""), (b'n', b"")], false, b"")?;
    if p.info(if set {
        b"setcap [-v] {-r|cap_NAME=FLAGS} FILE\n"
    } else {
        b"getcap [-vn] FILE...\n"
    })? {
        return Ok(());
    }
    let verify = p.flags.contains(&b'v');
    let numeric = p.flags.contains(&b'n');
    let remove = p.flags.contains(&b'r');
    let (expected, paths) = match (set, remove, numeric, &p.operands[..]) {
        (true, false, false, [spec, _]) => (Some(Caps::parse(spec)?), &p.operands[1..]),
        (true, true, false, [_]) | (false, false, _, [_, ..]) => (None, &p.operands[..]),
        _ => return Err("invalid file capability invocation".into()),
    };
    let edit = set && !verify;
    sys.attr_inputs(
        paths,
        if edit { AttrOp::Xattr } else { AttrOp::Read },
        false,
        false,
        false,
        None,
    )?;
    let fail = |e| format!("file capability: Linux errno {e}");
    for &path in paths {
        let meta = sys.attr_stat(path, false).map_err(fail)?;
        if meta.st_mode & 0o170000 != 0o100000 {
            return Err("expected regular file".into());
        }
        if edit {
            if let Some(ref cap) = expected {
                sys.xattr_set(path, ATTR, &cap.encode(), 0, false)
                    .map_err(fail)?
            } else {
                sys.xattr_remove(path, ATTR, false).map_err(fail)?
            }
            continue;
        }
        let cap = match sys.xattr_get(path, ATTR, false) {
            Ok(raw) => Some(Caps::decode(&raw)?),
            Err(61) => None,
            Err(e) => return Err(fail(e)),
        };
        if set {
            if cap != expected {
                return Err("file capabilities differ".into());
            }
            write_fd(1, path)?;
            write_fd(1, b": OK\n")?;
        } else if verify || cap.is_some() {
            write_fd(1, path)?;
            if let Some(c) = cap {
                write_fd(1, b" ")?;
                write_fd(1, c.show().as_bytes())?;
                if numeric && c.root != 0 {
                    write_fd(1, format!(" [rootid={}]", c.root).as_bytes())?
                }
            }
            write_fd(1, b"\n")?
        }
    }
    Ok(())
}
