// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::acl_xattr::kmod_normalize_name;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const KMOD_VERSION_TEXT: &[u8] = b"kmod version 34.3\n+ZSTD +XZ +ZLIB +OPENSSL\n";

const KMOD_HELP: &[u8] = b"\
kmod - Manage kernel modules: list, load, unload, etc
Usage:
\tkmod [options] command [command_options]

Options:
\t-V, --version     show version
\t-h, --help        show this help

Commands:
  help         show help message
  list         list currently loaded modules
  static-nodes output the static-node information installed with the currently running kernel

kmod also handles gracefully if called from following symlinks:
  lsmod        compat lsmod command
  rmmod        compat rmmod command
  insmod       compat insmod command
  modinfo      compat modinfo command
  modprobe     compat modprobe command
  depmod       compat depmod command\n";

const DEPMOD_HELP: &[u8] = b"\
Usage:
\tdepmod -[aA] [options] [forced_version]

If no arguments (except options) are given, \"depmod -a\" is assumed

depmod will output a dependency list suitable for the modprobe utility.

Options:
\t-a, --all            Probe all modules
\t-A, --quick          Only does the work if there's a new module
\t-e, --errsyms        Report not supplied symbols
\t-n, --show           Write the dependency file on stdout only
\t-P, --symbol-prefix  Architecture symbol prefix
\t-C, --config=PATH    Read configuration from PATH
\t-v, --verbose        Enable verbose mode
\t-w, --warn           Warn on duplicates
\t-V, --version        show version
\t-h, --help           show this help

The following options are useful for people managing distributions:
\t-b, --basedir=DIR    Root path (default: /).
\t-m, --moduledir=DIR  Module directory (default: /lib/modules).
\t-o, --outdir=DIR     Output root path (default: same as <basedir>).
\t-F, --filesyms=FILE  Use the file instead of the
\t                     current kernel symbols.
\t-E, --symvers=FILE   Use Module.symvers file to check
\t                     symbol versions.\n";

const INSMOD_HELP: &[u8] = b"\
Usage:
\tinsmod [options] filename [module options]
Options:
\t-f, --force       DANGEROUS: forces a module load, may cause
\t                  data corruption and crash your machine
\t-s, --syslog      print to syslog, not stderr
\t-v, --verbose     enables more messages
\t-V, --version     show version
\t-h, --help        show this help\n";

const LSMOD_HELP: &[u8] = b"\
Usage:
\tlsmod [options]
Options:
\t-s, --syslog      print to syslog, not stderr
\t-v, --verbose     enables more messages
\t-V, --version     show version
\t-h, --help        show this help\n";

const MODINFO_HELP: &[u8] = b"\
Usage:
\tmodinfo [options] <modulename|filename> [args]
Options:
\t-a, --author                Print only 'author'
\t-d, --description           Print only 'description'
\t-l, --license               Print only 'license'
\t-p, --parameters            Print only 'parm'
\t-n, --filename              Print only 'filename'
\t-0, --null                  Use \\0 instead of \\n
\t-m, --modname               Handle argument as module name instead of alias or filename
\t-F, --field=FIELD           Print only provided FIELD
\t-k, --set-version=VERSION   Use VERSION instead of `uname -r`
\t-b, --basedir=DIR           Use DIR as filesystem root for /lib/modules
\t-V, --version               Show version
\t-h, --help                  Show this help\n";

const MODPROBE_HELP: &[u8] = b"\
Usage:
\tmodprobe [options] [-i] [-b] modulename
\tmodprobe [options] -a [-i] [-b] modulename [modulename...]
\tmodprobe [options] -r [-i] modulename
\tmodprobe [options] -r -a [-i] modulename [modulename...]
\tmodprobe [options] -c
\tmodprobe [options] --dump-modversions filename
Management Options:
\t-a, --all                   Consider every non-argument to
\t                            be a module name to be inserted
\t                            or removed (-r)
\t-r, --remove                Remove modules instead of inserting
\t    --remove-dependencies   Deprecated: use --remove-holders
\t    --remove-holders        Also remove module holders (use together with -r)
\t-w, --wait=<MSEC>           When removing a module, wait up to MSEC for
\t                            module's refcount to become 0 so it can be
\t                            removed (use together with -r)
\t    --first-time            Fail if module already inserted or removed
\t-i, --ignore-install        Ignore install commands
\t-i, --ignore-remove         Ignore remove commands
\t-b, --use-blacklist         Apply blacklist to resolved alias.
\t-f, --force                 Force module insertion or removal.
\t                            implies --force-modversions and
\t                            --force-vermagic
\t    --force-modversion      Ignore module's version
\t    --force-vermagic        Ignore module's version magic

Query Options:
\t-R, --resolve-alias         Only lookup and print alias and exit
\t-D, --show-depends          Only print module dependencies and exit
\t-c, --showconfig            Print out known configuration and exit
\t-c, --show-config           Same as --showconfig
\t    --show-modversions      Dump module symbol version and exit
\t    --dump-modversions      Same as --show-modversions
\t    --show-exports          Only print module exported symbol versions and exit

General Options:
\t-n, --dry-run               Do not execute operations, just print out
\t-n, --show                  Same as --dry-run
\t-C, --config=FILE           Use FILE instead of default search paths
\t-d, --dirname=DIR           Use DIR as filesystem root for /lib/modules
\t-S, --set-version=VERSION   Use VERSION instead of `uname -r`
\t-s, --syslog                print to syslog, not stderr
\t-q, --quiet                 disable messages
\t-v, --verbose               enables more messages
\t-V, --version               show version
\t-h, --help                  show this help\n";

const RMMOD_HELP: &[u8] = b"\
Usage:
\trmmod [options] [list of modulenames]
Options:
\t-f, --force       DANGEROUS: forces a module unload and may
\t                  crash your machine
\t-s, --syslog      print to syslog, not stderr
\t-v, --verbose     enables more messages
\t-V, --version     show version
\t-h, --help        show this help\n";

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn emit_first_line_err(sys: &mut dyn Sys, stderr: &[u8]) -> i32 {
    let end = stderr.iter().position(|&b| b == b'\n').unwrap_or(stderr.len());
    let mut out = stderr[..end].to_vec();
    out.push(b'\n');
    emit_stderr(sys, &out);
    1
}

fn read_u16(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s: [u8; 2] = b.get(off..off + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(s)
    } else {
        u16::from_be_bytes(s)
    })
}

fn read_u32(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(s)
    } else {
        u32::from_be_bytes(s)
    })
}

fn read_u64(b: &[u8], off: usize, le: bool) -> Option<u64> {
    let s: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(s)
    } else {
        u64::from_be_bytes(s)
    })
}

fn extract_modinfo_section(elf: &[u8]) -> Option<&[u8]> {
    if elf.len() < 52 || &elf[..4] != b"\x7fELF" {
        return None;
    }
    let class = elf[4];
    let le = match elf[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let (shoff, shentsize, shnum, shstrndx) = match class {
        2 => (
            read_u64(elf, 40, le)? as usize,
            read_u16(elf, 58, le)? as usize,
            read_u16(elf, 60, le)? as usize,
            read_u16(elf, 62, le)? as usize,
        ),
        1 => (
            read_u32(elf, 32, le)? as usize,
            read_u16(elf, 46, le)? as usize,
            read_u16(elf, 48, le)? as usize,
            read_u16(elf, 50, le)? as usize,
        ),
        _ => return None,
    };
    if shstrndx >= shnum || shentsize < 40 {
        return None;
    }
    let sh_slice = |idx: usize| -> Option<(usize, usize, usize)> {
        let base = shoff.checked_add(idx.checked_mul(shentsize)?)?;
        if class == 2 {
            let name_off = read_u32(elf, base, le)? as usize;
            let off = read_u64(elf, base + 24, le)? as usize;
            let sz = read_u64(elf, base + 32, le)? as usize;
            Some((name_off, off, sz))
        } else {
            let name_off = read_u32(elf, base, le)? as usize;
            let off = read_u32(elf, base + 16, le)? as usize;
            let sz = read_u32(elf, base + 20, le)? as usize;
            Some((name_off, off, sz))
        }
    };
    let (_, str_off, str_sz) = sh_slice(shstrndx)?;
    let strtab = elf.get(str_off..str_off.checked_add(str_sz)?)?;
    for idx in 0..shnum {
        let (name_off, off, sz) = sh_slice(idx)?;
        if let Some(rest) = strtab.get(name_off..) {
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            if &rest[..end] == b".modinfo" {
                return elf.get(off..off.checked_add(sz)?);
            }
        }
    }
    None
}

fn maybe_decompress_ko(raw: Vec<u8>) -> Option<Vec<u8>> {
    if raw.starts_with(b"\x7fELF") {
        return Some(raw);
    }
    if raw.len() >= 10 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 8 {
        let flags = raw[3];
        let mut pos = 10usize;
        if (flags & 4) != 0 {
            let xlen = u16::from_le_bytes([*raw.get(pos)?, *raw.get(pos + 1)?]) as usize;
            pos += 2 + xlen;
        }
        if (flags & 8) != 0 {
            while *raw.get(pos)? != 0 {
                pos += 1;
            }
            pos += 1;
        }
        if (flags & 16) != 0 {
            while *raw.get(pos)? != 0 {
                pos += 1;
            }
            pos += 1;
        }
        if (flags & 2) != 0 {
            pos += 2;
        }
        // Raw deflate stream starts at pos; wrap dummy zlib header if needed, or try raw.
        let deflate = raw.get(pos..raw.len().checked_sub(8)?)?;
        let mut z = Vec::with_capacity(deflate.len() + 2);
        z.extend_from_slice(&[0x78, 0x9c]);
        z.extend_from_slice(deflate);
        if let Ok(dec) = zlib_decompress(&z, 64 * 1024 * 1024) {
            return Some(dec);
        }
    }
    None
}

fn run_lsmod_impl(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 4] = [
        OptSpec { long: "syslog", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    ];
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => return emit_first_line_err(sys, &e.stderr),
    };
    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, LSMOD_HELP),
            OptEvent::Version => return emit_out(sys, prog, KMOD_VERSION_TEXT),
            OptEvent::Option { val: 104, .. } => return emit_out(sys, prog, LSMOD_HELP),
            OptEvent::Option { val: 86, .. } => return emit_out(sys, prog, KMOD_VERSION_TEXT),
            _ => {}
        }
    }
    let data = sys.read_file(b"/proc/modules").unwrap_or_default();
    let mut out = String::from("Module                  Size  Used by\n");
    for line in String::from_utf8_lossy(&data).lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let name = cols[0];
        let size: i64 = cols[1].parse().unwrap_or(0);
        let use_count: i64 = cols[2].parse().unwrap_or(0);
        let proc_holders = cols[3].trim_end_matches(',');
        let sys_holders = if use_count > 0 || (proc_holders != "-" && !proc_holders.is_empty()) {
            sys.read_dir(format!("/sys/module/{name}/holders").as_bytes())
                .ok()
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|(n, _)| String::from_utf8_lossy(&n).into_owned())
                        .collect::<Vec<String>>()
                        .join(",")
                })
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        if let Some(holders) = sys_holders {
            out.push_str(&format!("{name:<19} {size:>8}  {use_count} {holders}\n"));
        } else if proc_holders == "-" || proc_holders.is_empty() {
            out.push_str(&format!("{name:<19} {size:>8}  {use_count}\n"));
        } else {
            out.push_str(&format!("{name:<19} {size:>8}  {use_count} {proc_holders}\n"));
        }
    }
    emit_out(sys, prog, out.as_bytes())
}

fn modname_from_filename(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    let stem = base
        .strip_suffix(".ko.gz")
        .or_else(|| base.strip_suffix(".ko.xz"))
        .or_else(|| base.strip_suffix(".ko.zst"))
        .or_else(|| base.strip_suffix(".ko"))
        .unwrap_or(base);
    String::from_utf8_lossy(&kmod_normalize_name(stem.as_bytes())).into_owned()
}

fn run_modinfo(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 12] = [
        OptSpec { long: "author", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "description", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "license", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "parameters", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
        OptSpec { long: "filename", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "null", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
        OptSpec { long: "modname", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
        OptSpec { long: "field", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
        OptSpec { long: "set-version", short: Some(b'k'), arg_kind: OptArgKind::Required, val: b'k' as i32 },
        OptSpec { long: "basedir", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
        OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    ];
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => return emit_first_line_err(sys, &e.stderr),
    };

    let mut field: Option<String> = None;
    let mut sep = '\n';
    let mut modname_only = false;
    let mut set_ver: Option<String> = None;
    let mut basedir = String::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, MODINFO_HELP),
            OptEvent::Version => return emit_out(sys, prog, KMOD_VERSION_TEXT),
            OptEvent::Option { val, arg } => match val {
                97 => field = Some(String::from("author")),
                100 => field = Some(String::from("description")),
                108 => field = Some(String::from("license")),
                112 => field = Some(String::from("parm")),
                110 => field = Some(String::from("filename")),
                48 => sep = '\0',
                109 => modname_only = true,
                70 => field = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                107 => set_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                98 => basedir = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned(),
                86 => return emit_out(sys, prog, KMOD_VERSION_TEXT),
                104 => return emit_out(sys, prog, MODINFO_HELP),
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, b"modinfo: missing module or filename.\n");
        return 1;
    }

    let ver = match set_ver {
        Some(v) => v,
        None => sys
            .uname()
            .map(|u| String::from_utf8_lossy(&u.release).into_owned())
            .unwrap_or_default(),
    };
    let root = if basedir.is_empty() {
        format!("/lib/modules/{ver}")
    } else {
        format!("{}/lib/modules/{ver}", basedir.trim_end_matches('/'))
    };

    let mut out = String::new();
    let mut had_err = false;
    for op in parsed.operands {
        let arg_s = String::from_utf8_lossy(op);
        let resolved_path = if !modname_only && sys.stat(op, true).is_ok() {
            String::from(arg_s.as_ref())
        } else {
            let norm = String::from_utf8_lossy(&kmod_normalize_name(op)).into_owned();
            let dep_data = sys.read_file(format!("{root}/modules.dep").as_bytes()).unwrap_or_default();
            let found = String::from_utf8_lossy(&dep_data).lines().find_map(|ln| {
                let path = ln.split(':').next()?.trim();
                if modname_from_filename(path) == norm {
                    Some(format!("{root}/{path}"))
                } else {
                    None
                }
            });
            match found {
                Some(p) => p,
                None => {
                    had_err = true;
                    let msg = format!("modinfo: ERROR: Module {arg_s} not found.\n");
                    emit_stderr(sys, msg.as_bytes());
                    continue;
                }
            }
        };

        if field.as_deref() == Some("filename") {
            out.push_str(&resolved_path);
            out.push(sep);
            continue;
        }
        if field.is_none() {
            out.push_str(&format!("{:<16}{resolved_path}{sep}", "filename:"));
        }

        let raw = match sys.read_file(resolved_path.as_bytes()) {
            Ok(d) => d,
            Err(_) => {
                had_err = true;
                let msg = format!("modinfo: ERROR: could not open {resolved_path}\n");
                emit_stderr(sys, msg.as_bytes());
                continue;
            }
        };
        let Some(elf) = maybe_decompress_ko(raw) else {
            had_err = true;
            continue;
        };
        let Some(mi) = extract_modinfo_section(&elf) else {
            continue;
        };

        struct ParamInfo {
            name: String,
            desc: Option<String>,
            ptype: Option<String>,
        }
        let mut params: Vec<ParamInfo> = Vec::new();
        for rec in mi.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let rec_s = String::from_utf8_lossy(rec);
            let Some((k, v)) = rec_s.split_once('=') else {
                continue;
            };
            if k == "parm" || k == "parmtype" {
                if let Some((pn, pval)) = v.split_once(':') {
                    if let Some(p) = params.iter_mut().find(|x| x.name == pn) {
                        if k == "parm" {
                            p.desc = Some(String::from(pval));
                        } else {
                            p.ptype = Some(String::from(pval));
                        }
                    } else {
                        params.push(ParamInfo {
                            name: String::from(pn),
                            desc: (k == "parm").then(|| String::from(pval)),
                            ptype: (k == "parmtype").then(|| String::from(pval)),
                        });
                    }
                }
                if field.as_deref() == Some(k) {
                    out.push_str(v);
                    out.push(sep);
                }
                continue;
            }
            if let Some(ref f) = field {
                if f == k {
                    out.push_str(v);
                    out.push(sep);
                }
            } else {
                let tag = format!("{k}:");
                out.push_str(&format!("{tag:<16}{v}{sep}"));
            }
        }
        if field.is_none() {
            for p in params {
                match (p.desc, p.ptype) {
                    (Some(d), Some(t)) => {
                        out.push_str(&format!("{:<16}{}:{} ({t}){sep}", "parm:", p.name, d));
                    }
                    (Some(d), None) => {
                        out.push_str(&format!("{:<16}{}:{d}{sep}", "parm:", p.name));
                    }
                    (None, Some(t)) => {
                        out.push_str(&format!("{:<16}{}:{t}{sep}", "parm:", p.name));
                    }
                    (None, None) => {}
                }
            }
        }
    }

    if !out.is_empty() && write_stdout_checked(sys, prog, out.as_bytes(), 1).is_err() {
        return 1;
    }
    if had_err { 1 } else { 0 }
}

fn run_modprobe(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 25] = [
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "remove", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "remove-dependencies", short: None, arg_kind: OptArgKind::None, val: 256 },
        OptSpec { long: "remove-holders", short: None, arg_kind: OptArgKind::None, val: 256 },
        OptSpec { long: "wait", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
        OptSpec { long: "first-time", short: None, arg_kind: OptArgKind::None, val: 257 },
        OptSpec { long: "ignore-install", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "ignore-remove", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "use-blacklist", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "force-modversion", short: None, arg_kind: OptArgKind::None, val: 258 },
        OptSpec { long: "force-vermagic", short: None, arg_kind: OptArgKind::None, val: 259 },
        OptSpec { long: "resolve-alias", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
        OptSpec { long: "show-depends", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
        OptSpec { long: "showconfig", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "show-config", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "show-modversions", short: None, arg_kind: OptArgKind::None, val: 260 },
        OptSpec { long: "dump-modversions", short: None, arg_kind: OptArgKind::None, val: 260 },
        OptSpec { long: "show-exports", short: None, arg_kind: OptArgKind::None, val: 261 },
        OptSpec { long: "dry-run", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "show", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "config", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
        OptSpec { long: "dirname", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
        OptSpec { long: "set-version", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "syslog", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    ];
    const EXTRA: [OptSpec<'static>; 4] = [
        OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    ];
    let mut all_specs = Vec::with_capacity(SPECS.len() + EXTRA.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&EXTRA);

    let parsed = match parse_getopt_long(
        prog,
        args,
        &all_specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => return emit_first_line_err(sys, &e.stderr),
    };

    let mut show_depends = false;
    let mut resolve_alias = false;
    let mut dirname = String::new();
    let mut set_ver: Option<String> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, MODPROBE_HELP),
            OptEvent::Version => return emit_out(sys, prog, KMOD_VERSION_TEXT),
            OptEvent::Option { val, arg } => match val {
                68 => show_depends = true,
                82 => resolve_alias = true,
                100 => dirname = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned(),
                83 => set_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                86 => return emit_out(sys, prog, KMOD_VERSION_TEXT),
                104 => return emit_out(sys, prog, MODPROBE_HELP),
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, b"modprobe: FATAL: missing parameters.\n");
        return 1;
    }

    let ver = match set_ver {
        Some(v) => v,
        None => sys
            .uname()
            .map(|u| String::from_utf8_lossy(&u.release).into_owned())
            .unwrap_or_default(),
    };
    let root = if dirname.is_empty() {
        format!("/lib/modules/{ver}")
    } else {
        format!("{}/lib/modules/{ver}", dirname.trim_end_matches('/'))
    };

    let mut dep_map: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut path_to_mod: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(dep_data) = sys.read_file(format!("{root}/modules.dep").as_bytes()) {
        for line in String::from_utf8_lossy(&dep_data).lines() {
            let Some((left, right)) = line.split_once(':') else {
                continue;
            };
            let rel = String::from(left.trim());
            let mname = modname_from_filename(&rel);
            let deps: Vec<String> = right.split_whitespace().map(String::from).collect();
            path_to_mod.insert(rel.clone(), mname.clone());
            dep_map.insert(mname, (rel, deps));
        }
    }
    let mut builtin_set: BTreeSet<String> = BTreeSet::new();
    if let Ok(bdata) = sys.read_file(format!("{root}/modules.builtin").as_bytes()) {
        for line in String::from_utf8_lossy(&bdata).lines() {
            let rel = line.trim();
            if !rel.is_empty() {
                builtin_set.insert(modname_from_filename(rel));
            }
        }
    }

    let target = String::from_utf8_lossy(&kmod_normalize_name(parsed.operands[0])).into_owned();
    if resolve_alias {
        if dep_map.contains_key(&target) || builtin_set.contains(&target) {
            return emit_out(sys, prog, format!("{target}\n").as_bytes());
        }
        return 1;
    }

    if builtin_set.contains(&target) {
        if show_depends {
            return emit_out(sys, prog, format!("builtin {target}\n").as_bytes());
        }
        return 0;
    }

    if !dep_map.contains_key(&target) {
        let msg = format!(
            "modprobe: FATAL: Module {} not found in directory {root}\n",
            String::from_utf8_lossy(parsed.operands[0])
        );
        emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    fn dfs_order(
        m: &str,
        dep_map: &BTreeMap<String, (String, Vec<String>)>,
        path_to_mod: &BTreeMap<String, String>,
        seen: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        if !seen.insert(String::from(m)) {
            return;
        }
        if let Some((rel, deps)) = dep_map.get(m) {
            for dpath in deps.iter().rev() {
                if let Some(dm) = path_to_mod.get(dpath) {
                    dfs_order(dm, dep_map, path_to_mod, seen, out);
                }
            }
            out.push(rel.clone());
        }
    }

    let mut seen = BTreeSet::new();
    let mut load_rels = Vec::new();
    dfs_order(&target, &dep_map, &path_to_mod, &mut seen, &mut load_rels);

    if show_depends {
        let mut out = String::new();
        for rel in load_rels {
            out.push_str(&format!("insmod {root}/{rel} \n"));
        }
        return emit_out(sys, prog, out.as_bytes());
    }
    0
}

fn run_simple_help_ver(
    prog: &[u8],
    args: &[&[u8]],
    specs: &[OptSpec<'static>],
    help: &[u8],
    sys: &mut dyn Sys,
) -> Result<Vec<Vec<u8>>, i32> {
    let parsed = match parse_getopt_long(
        prog,
        args,
        specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => return Err(emit_first_line_err(sys, &e.stderr)),
    };
    for ev in parsed.events {
        match ev {
            OptEvent::Help => return Err(emit_out(sys, prog, help)),
            OptEvent::Version => return Err(emit_out(sys, prog, KMOD_VERSION_TEXT)),
            OptEvent::Option { val: 104, .. } => return Err(emit_out(sys, prog, help)),
            OptEvent::Option { val: 86, .. } => return Err(emit_out(sys, prog, KMOD_VERSION_TEXT)),
            _ => {}
        }
    }
    Ok(parsed.operands.into_iter().map(|s| s.to_vec()).collect())
}

fn run_kmod_main(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 2] = [
        OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    ];
    let ops = match run_simple_help_ver(prog, args, &SPECS, KMOD_HELP, sys) {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    if ops.is_empty() || ops[0] == b"help" {
        return emit_out(sys, prog, KMOD_HELP);
    }
    match ops[0].as_slice() {
        b"list" => run_lsmod_impl(prog, &[], sys),
        b"static-nodes" => 0,
        _ => {
            let msg = format!(
                "kmod: invalid command '{}'\n",
                String::from_utf8_lossy(&ops[0])
            );
            emit_stderr(sys, msg.as_bytes());
            1
        }
    }
}

fn run_depmod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 14] = [
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "quick", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
        OptSpec { long: "errsyms", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "show", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "symbol-prefix", short: Some(b'P'), arg_kind: OptArgKind::Required, val: b'P' as i32 },
        OptSpec { long: "config", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "warn", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
        OptSpec { long: "basedir", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
        OptSpec { long: "moduledir", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
        OptSpec { long: "outdir", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "filesyms", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
        OptSpec { long: "symvers", short: Some(b'E'), arg_kind: OptArgKind::Required, val: b'E' as i32 },
        OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];
    match run_simple_help_ver(prog, args, &SPECS, DEPMOD_HELP, sys) {
        Ok(_) => 0,
        Err(rc) => rc,
    }
}

fn run_insmod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 5] = [
        OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "syslog", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    ];
    match run_simple_help_ver(prog, args, &SPECS, INSMOD_HELP, sys) {
        Ok(ops) if ops.is_empty() => {
            emit_stderr(sys, b"insmod: ERROR: missing filename.\n");
            1
        }
        Ok(_) => 1,
        Err(rc) => rc,
    }
}

fn run_rmmod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 5] = [
        OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "syslog", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    ];
    match run_simple_help_ver(prog, args, &SPECS, RMMOD_HELP, sys) {
        Ok(ops) if ops.is_empty() => {
            emit_stderr(sys, b"rmmod: ERROR: missing module name.\n");
            1
        }
        Ok(_) => 1,
        Err(rc) => rc,
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    match prog {
        b"lsmod" => run_lsmod_impl(prog, args, sys),
        b"modinfo" => run_modinfo(prog, args, sys),
        b"modprobe" => run_modprobe(prog, args, sys),
        b"depmod" => run_depmod(prog, args, sys),
        b"insmod" => run_insmod(prog, args, sys),
        b"rmmod" => run_rmmod(prog, args, sys),
        _ => run_kmod_main(prog, args, sys),
    }
}
