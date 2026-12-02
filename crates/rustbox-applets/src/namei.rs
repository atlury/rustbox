// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::{lookup_group_by_gid, lookup_uid_in_passwd};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warnx, mode_file_type, xstrmode_bytes,
};
use rustbox_sys::{FileStat, Sys};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const MAXSYMLINKS: usize = 256;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

const FLAG_NOLINKS: u32 = 1 << 1;
const FLAG_MODES: u32 = 1 << 2;
const FLAG_MNTS: u32 = 1 << 3;
const FLAG_OWNERS: u32 = 1 << 4;
const FLAG_VERTICAL: u32 = 1 << 5;
const FLAG_CONTEXT: u32 = 1 << 6;

struct NameiNode {
    st: FileStat,
    name: Vec<u8>,
    abslink: Vec<u8>,
    relstart: usize,
    level: usize,
    mountpoint: bool,
    noent: i32,
    context: Option<Vec<u8>>,
}

const SPECS: [OptSpec<'static>; 9] = [
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "mountpoints",
        short: Some(b'x'),
        arg_kind: OptArgKind::None,
        val: b'x' as i32,
    },
    OptSpec {
        long: "modes",
        short: Some(b'm'),
        arg_kind: OptArgKind::None,
        val: b'm' as i32,
    },
    OptSpec {
        long: "owners",
        short: Some(b'o'),
        arg_kind: OptArgKind::None,
        val: b'o' as i32,
    },
    OptSpec {
        long: "long",
        short: Some(b'l'),
        arg_kind: OptArgKind::None,
        val: b'l' as i32,
    },
    OptSpec {
        long: "nosymlinks",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "vertical",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
    OptSpec {
        long: "context",
        short: Some(b'Z'),
        arg_kind: OptArgKind::None,
        val: b'Z' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let prog = if short.is_empty() { b"namei".as_slice() } else { short };
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(prog);
    out.extend_from_slice(
        b" [options] <pathname>...\n\nFollow a pathname until a terminal point is found.\n\nOptions:\n -x, --mountpoints   show mount point directories with a 'D'\n -m, --modes         show the mode bits of each file\n -o, --owners        show owner and group name of each file\n -l, --long          use a long listing format (-m -o -v) \n -n, --nosymlinks    don't follow symlinks\n -v, --vertical      vertical align of modes and owners\n -h, --help          display this help\n -V, --version       display version\n\nFor more details see namei(1).\n",
    );
    out
}

fn readlink_into_node(sys: &dyn Sys, node: &mut NameiNode, path: &[u8]) {
    let Ok(sym) = sys.readlink(path) else {
        return;
    };
    if sym.is_empty() {
        return;
    }
    if sym[0] != b'/' {
        if let Some(slash) = path.iter().rposition(|&b| b == b'/') {
            node.relstart = slash + 1;
            let mut abs = Vec::with_capacity(slash + 1 + sym.len());
            abs.extend_from_slice(&path[..slash]);
            abs.push(b'/');
            abs.extend_from_slice(&sym);
            node.abslink = abs;
            return;
        }
    }
    node.relstart = 0;
    node.abslink = sym;
}

fn make_node(
    sys: &dyn Sys,
    flags: u32,
    parent: Option<&NameiNode>,
    path: &[u8],
    fname: &[u8],
    level: usize,
    uids: &mut Vec<(u32, Vec<u8>)>,
    gids: &mut Vec<(u32, Vec<u8>)>,
    passwd: &[u8],
    group: &[u8],
) -> NameiNode {
    let mut node = NameiNode {
        st: FileStat::default(),
        name: fname.to_vec(),
        abslink: Vec::new(),
        relstart: 0,
        level,
        mountpoint: false,
        noent: 0,
        context: None,
    };
    if (flags & FLAG_CONTEXT) != 0 {
        if let Ok(mut ctx) = sys.xattr_get(path, b"security.selinux", false) {
            while ctx.last() == Some(&0) {
                ctx.pop();
            }
            if !ctx.is_empty() {
                node.context = Some(ctx);
            }
        }
    }
    match sys.stat(path, false) {
        Ok(st) => node.st = st,
        Err(errno) => {
            node.noent = errno;
            return node;
        }
    }
    if mode_file_type(node.st.mode) == S_IFLNK {
        readlink_into_node(sys, &mut node, path);
    }
    if (flags & FLAG_OWNERS) != 0 {
        if !uids.iter().any(|(u, _)| *u == node.st.uid) {
            let name = lookup_uid_in_passwd(passwd, node.st.uid)
                .map(|s| s.to_vec())
                .unwrap_or_else(|| format!("{}", node.st.uid).into_bytes());
            uids.push((node.st.uid, name));
        }
        if !gids.iter().any(|(g, _)| *g == node.st.gid) {
            let name = lookup_group_by_gid(group, node.st.gid)
                .map(|s| s.to_vec())
                .unwrap_or_else(|| format!("{}", node.st.gid).into_bytes());
            gids.push((node.st.gid, name));
        }
    }
    if (flags & FLAG_MNTS) != 0 && mode_file_type(node.st.mode) == S_IFDIR {
        let mut parent_st = None;
        if let Some(p) = parent {
            if mode_file_type(p.st.mode) == S_IFDIR {
                parent_st = Some(p.st);
            }
        }
        if parent_st.is_none() {
            let mut dotdot = path.to_vec();
            dotdot.extend_from_slice(b"/..");
            parent_st = sys.stat(&dotdot, true).ok();
        }
        if let Some(sb) = parent_st {
            if sb.dev != node.st.dev || sb.ino == node.st.ino {
                node.mountpoint = true;
            }
        }
    }
    node
}

fn add_namei_chain(
    sys: &dyn Sys,
    flags: u32,
    orgpath: &[u8],
    start: usize,
    base_level: usize,
    uids: &mut Vec<(u32, Vec<u8>)>,
    gids: &mut Vec<(u32, Vec<u8>)>,
    passwd: &[u8],
    group: &[u8],
) -> Vec<NameiNode> {
    let mut nodes: Vec<NameiNode> = Vec::new();
    let mut path = orgpath.to_vec();
    let mut idx = start;

    if idx < path.len() && path[idx] == b'/' {
        while idx < path.len() && path[idx] == b'/' {
            idx += 1;
        }
        let node = make_node(
            sys, flags, nodes.last(), b"/", b"/", base_level, uids, gids, passwd, group,
        );
        nodes.push(node);
    }

    while idx < path.len() {
        let mut end = idx;
        while end < path.len() && path[end] != b'/' {
            end += 1;
        }
        let fname = path[idx..end].to_vec();
        let node_path = path[..end].to_vec();
        let node = make_node(
            sys,
            flags,
            nodes.last(),
            &node_path,
            &fname,
            base_level,
            uids,
            gids,
            passwd,
            group,
        );
        nodes.push(node);

        if end >= path.len() {
            break;
        }
        while end < path.len() && path[end] == b'/' {
            end += 1;
        }
        idx = end;
        if idx >= path.len() {
            break;
        }
    }
    let _ = &mut path;
    nodes
}

fn expand_symlinks(
    sys: &dyn Sys,
    flags: u32,
    nodes: Vec<NameiNode>,
    uids: &mut Vec<(u32, Vec<u8>)>,
    gids: &mut Vec<(u32, Vec<u8>)>,
    passwd: &[u8],
    group: &[u8],
) -> (Vec<NameiNode>, bool) {
    let mut out = nodes;
    let mut i = 0usize;
    let mut symcount = 0usize;
    while i < out.len() {
        if out[i].noent == 0 && mode_file_type(out[i].st.mode) == S_IFLNK {
            symcount += 1;
            if symcount > MAXSYMLINKS {
                out.truncate(i + 1);
                return (out, false);
            }
            let target = out[i].abslink.clone();
            let relstart = out[i].relstart;
            let level = out[i].level + 1;
            let inserted = add_namei_chain(
                sys, flags, &target, relstart, level, uids, gids, passwd, group,
            );
            let tail = out.split_off(i + 1);
            out.extend(inserted);
            out.extend(tail);
        }
        i += 1;
    }
    (out, true)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut flags: u32 = 0;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'l' as i32 => flags |= FLAG_OWNERS | FLAG_MODES | FLAG_VERTICAL,
                x if x == b'm' as i32 => flags |= FLAG_MODES,
                x if x == b'n' as i32 => flags |= FLAG_NOLINKS,
                x if x == b'o' as i32 => flags |= FLAG_OWNERS,
                x if x == b'x' as i32 => flags |= FLAG_MNTS,
                x if x == b'v' as i32 => flags |= FLAG_VERTICAL,
                x if x == b'Z' as i32 => flags |= FLAG_CONTEXT,
                _ => return 1,
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"pathname argument is missing"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let (passwd, group) = if (flags & FLAG_OWNERS) != 0 {
        (
            sys.read_file(b"/etc/passwd").unwrap_or_default(),
            sys.read_file(b"/etc/group").unwrap_or_default(),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let mut uids: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut gids: Vec<(u32, Vec<u8>)> = Vec::new();

    let mut rc = 0;
    let mut chains: Vec<(&[u8], Vec<NameiNode>, bool)> = Vec::with_capacity(parsed.operands.len());
    for &path in &parsed.operands {
        if sys.stat(path, true).is_err() {
            rc = 1;
        }
        let init = add_namei_chain(sys, flags, path, 0, 0, &mut uids, &mut gids, &passwd, &group);
        let (nodes, ok_sym) = if (flags & FLAG_NOLINKS) == 0 {
            expand_symlinks(sys, flags, init, &mut uids, &mut gids, &passwd, &group)
        } else {
            (init, true)
        };
        chains.push((path, nodes, ok_sym));
    }

    let uwidth = uids.iter().map(|(_, n)| n.len()).max().unwrap_or(0);
    let gwidth = gids.iter().map(|(_, n)| n.len()).max().unwrap_or(0);

    let mut out = Vec::new();
    for (path, nodes, ok_sym) in chains {
        out.extend_from_slice(b"f: ");
        out.extend_from_slice(path);
        out.push(b'\n');
        let mut printed_err = false;
        for nm in &nodes {
            if nm.noent != 0 {
                let mut blanks = 1usize;
                if (flags & FLAG_MODES) != 0 {
                    blanks += 9;
                }
                if (flags & FLAG_OWNERS) != 0 {
                    blanks += uwidth + gwidth + 2;
                }
                if (flags & FLAG_VERTICAL) == 0 {
                    blanks += 1;
                }
                if (flags & FLAG_CONTEXT) == 0 {
                    blanks += 1;
                }
                blanks += nm.level * 2;
                out.resize(out.len() + blanks + 1, b' ');
                out.extend_from_slice(&nm.name);
                out.extend_from_slice(b" - ");
                append_strerror(&mut out, nm.noent);
                out.push(b'\n');
                rc = 1;
                printed_err = true;
                break;
            }
            let mut md = xstrmode_bytes(nm.st.mode);
            if nm.mountpoint {
                md[0] = b'D';
            }
            if (flags & FLAG_VERTICAL) == 0 {
                out.resize(out.len() + nm.level * 2 + 1, b' ');
            }
            if (flags & FLAG_MODES) != 0 {
                out.extend_from_slice(&md);
            } else {
                out.push(md[0]);
            }
            if (flags & FLAG_OWNERS) != 0 {
                let uname = uids
                    .iter()
                    .find(|(u, _)| *u == nm.st.uid)
                    .map(|(_, n)| n.as_slice())
                    .unwrap_or(b"");
                let gname = gids
                    .iter()
                    .find(|(g, _)| *g == nm.st.gid)
                    .map(|(_, n)| n.as_slice())
                    .unwrap_or(b"");
                out.push(b' ');
                out.extend_from_slice(uname);
                if uname.len() < uwidth {
                    out.resize(out.len() + (uwidth - uname.len()), b' ');
                }
                out.push(b' ');
                out.extend_from_slice(gname);
                if gname.len() < gwidth {
                    out.resize(out.len() + (gwidth - gname.len()), b' ');
                }
            }
            if (flags & FLAG_CONTEXT) != 0 {
                out.push(b' ');
                if let Some(ref ctx) = nm.context {
                    out.extend_from_slice(ctx);
                    out.push(b' ');
                } else {
                    out.push(b'?');
                }
            }
            if (flags & FLAG_VERTICAL) != 0 {
                out.resize(out.len() + nm.level * 2, b' ');
            }
            out.push(b' ');
            out.extend_from_slice(&nm.name);
            if mode_file_type(nm.st.mode) == S_IFLNK {
                out.extend_from_slice(b" -> ");
                out.extend_from_slice(&nm.abslink[nm.relstart..]);
            }
            out.push(b'\n');
        }
        if !printed_err && !ok_sym {
            rc = 1;
            let mut msg = path.to_vec();
            msg.extend_from_slice(b": exceeded limit of symlinks");
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        }
    }

    if let Err(c) = write_stdout_checked(sys, program_name, &out, 1) {
        return c;
    }
    rc
}
