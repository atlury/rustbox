// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::acl_xattr::kmod_normalize_name;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::regex_bre::{RegexSyntax, compile_regex};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::Sys;
use rustbox_sys::mock::MockSys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked};
use crate::gzip_cmd::gzip_decompress_bytes;
use crate::xz_cmd::run_xzdec;
use crate::zstd_cmd::run_zstdcat;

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

const INDEX_MAGIC: u32 = 0xB007_F457;
const INDEX_VERSION: u32 = 0x0002_0001;
const INDEX_NODE_PREFIX: u32 = 0x8000_0000;
const INDEX_NODE_VALUES: u32 = 0x4000_0000;
const INDEX_NODE_CHILDS: u32 = 0x2000_0000;
const INDEX_NODE_MASK: u32 = 0x0FFF_FFFF;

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
    Some(if le { u16::from_le_bytes(s) } else { u16::from_be_bytes(s) })
}

fn read_u32(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(if le { u32::from_le_bytes(s) } else { u32::from_be_bytes(s) })
}

fn read_u64(b: &[u8], off: usize, le: bool) -> Option<u64> {
    let s: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(if le { u64::from_le_bytes(s) } else { u64::from_be_bytes(s) })
}

/// Normalize module or alias name, replacing `'-'` with `'_'` outside `[...]`.
fn normalize_underscores(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_bracket = false;
    for &b in bytes {
        match b {
            b'-' if !in_bracket => out.push(b'_'),
            b'[' => {
                if in_bracket {
                    return None;
                }
                in_bracket = true;
                out.push(b);
            }
            b']' => {
                if !in_bracket {
                    return None;
                }
                in_bracket = false;
                out.push(b);
            }
            _ => out.push(b),
        }
    }
    if in_bracket {
        return None;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn has_kmod_ext(path: &str) -> bool {
    path.ends_with(".ko")
        || path.ends_with(".ko.gz")
        || path.ends_with(".ko.xz")
        || path.ends_with(".ko.zst")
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

fn uncompress_relpath(relpath: &str) -> String {
    let stem = relpath
        .strip_suffix(".ko.gz")
        .or_else(|| relpath.strip_suffix(".ko.xz"))
        .or_else(|| relpath.strip_suffix(".ko.zst"))
        .or_else(|| relpath.strip_suffix(".ko"));
    match stem {
        Some(s) => format!("{s}.ko"),
        None => String::from(relpath),
    }
}

fn join_root_rel(root: &str, rel: &str) -> String {
    if rel.starts_with('/') {
        String::from(rel)
    } else if root.is_empty() || root == "/" {
        format!("/{rel}")
    } else {
        format!("{}/{rel}", root.trim_end_matches('/'))
    }
}

fn make_module_root(basedir: &str, moduledir: &str, ver: &str) -> String {
    let base = basedir.trim_end_matches('/');
    let mdir = moduledir.trim_start_matches('/').trim_end_matches('/');
    if base.is_empty() {
        if mdir.is_empty() {
            format!("/{ver}")
        } else {
            format!("/{mdir}/{ver}")
        }
    } else if mdir.is_empty() {
        format!("{base}/{ver}")
    } else {
        format!("{base}/{mdir}/{ver}")
    }
}

fn maybe_decompress_ko(raw: Vec<u8>) -> Option<Vec<u8>> {
    if raw.starts_with(b"\x7fELF") {
        return Some(raw);
    }
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        if let Ok(dec) = gzip_decompress_bytes(&raw) {
            return Some(dec);
        }
        if raw.len() >= 18 && raw[2] == 8 {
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
            let deflate = raw.get(pos..raw.len().checked_sub(8)?)?;
            let mut z = Vec::with_capacity(deflate.len() + 2);
            z.extend_from_slice(&[0x78, 0x9c]);
            z.extend_from_slice(deflate);
            if let Ok(dec) = zlib_decompress(&z, 64 * 1024 * 1024) {
                return Some(dec);
            }
        }
    }
    if raw.starts_with(b"\xFD7zXZ\x00") {
        let mut msys = MockSys::default();
        msys.stdin = raw;
        if run_xzdec(b"xzdec", &[], &mut msys) == 0 && !msys.stdout.is_empty() {
            return Some(msys.stdout);
        }
        return None;
    }
    if raw.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let mut msys = MockSys::default();
        msys.stdin = raw;
        if run_zstdcat(b"zstdcat", &[], &mut msys) == 0 && !msys.stdout.is_empty() {
            return Some(msys.stdout);
        }
        return None;
    }
    None
}

// --- ELF Section & Symbol Extraction ---

struct ElfSection {
    name: String,
    off: usize,
    sz: usize,
    link: usize,
}

struct ElfSym {
    name: String,
    crc: u64,
    is_weak: bool,
}

struct ParsedElf {
    modinfo: Vec<(String, String)>,
    exports: Vec<ElfSym>,
    deps: Vec<ElfSym>,
    modversions: Vec<ElfSym>,
}

fn cstr_at(buf: &[u8], off: usize) -> Option<&[u8]> {
    let rest = buf.get(off..)?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn parse_elf_sections(elf: &[u8]) -> Option<(bool, bool, Vec<ElfSection>)> {
    if elf.len() < 52 || &elf[..4] != b"\x7fELF" {
        return None;
    }
    let is_64 = match elf[4] {
        2 => true,
        1 => false,
        _ => return None,
    };
    let le = match elf[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let (shoff, shentsize, shnum, shstrndx) = if is_64 {
        if elf.len() < 64 {
            return None;
        }
        (
            read_u64(elf, 40, le)? as usize,
            read_u16(elf, 58, le)? as usize,
            read_u16(elf, 60, le)? as usize,
            read_u16(elf, 62, le)? as usize,
        )
    } else {
        (
            read_u32(elf, 32, le)? as usize,
            read_u16(elf, 46, le)? as usize,
            read_u16(elf, 48, le)? as usize,
            read_u16(elf, 50, le)? as usize,
        )
    };
    if shnum == 0 || shstrndx >= shnum || shentsize < if is_64 { 64 } else { 40 } {
        return None;
    }
    let raw_sh = |idx: usize| -> Option<(usize, usize, usize, usize)> {
        let base = shoff.checked_add(idx.checked_mul(shentsize)?)?;
        if is_64 {
            let name_off = read_u32(elf, base, le)? as usize;
            let off = read_u64(elf, base + 24, le)? as usize;
            let sz = read_u64(elf, base + 32, le)? as usize;
            let link = read_u32(elf, base + 40, le)? as usize;
            Some((name_off, off, sz, link))
        } else {
            let name_off = read_u32(elf, base, le)? as usize;
            let off = read_u32(elf, base + 16, le)? as usize;
            let sz = read_u32(elf, base + 20, le)? as usize;
            let link = read_u32(elf, base + 24, le)? as usize;
            Some((name_off, off, sz, link))
        }
    };
    let (_, str_off, str_sz, _) = raw_sh(shstrndx)?;
    let shstrtab = elf.get(str_off..str_off.checked_add(str_sz)?)?;
    let mut sections = Vec::with_capacity(shnum);
    for idx in 0..shnum {
        let (name_off, off, sz, link) = raw_sh(idx)?;
        let name = cstr_at(shstrtab, name_off)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        sections.push(ElfSection { name, off, sz, link });
    }
    Some((is_64, le, sections))
}

fn extract_modinfo_section(elf: &[u8]) -> Option<&[u8]> {
    let (_, _, sections) = parse_elf_sections(elf)?;
    let sec = sections.iter().find(|s| s.name == ".modinfo")?;
    elf.get(sec.off..sec.off.checked_add(sec.sz)?)
}

fn parse_modinfo_kv(mi: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for rec in mi.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let rec_s = String::from_utf8_lossy(rec);
        if let Some((k, v)) = rec_s.split_once('=') {
            out.push((String::from(k), String::from(v)));
        }
    }
    out
}

fn parse_elf_info(elf: &[u8]) -> Option<ParsedElf> {
    let (is_64, le, sections) = parse_elf_sections(elf)?;
    let modinfo = sections
        .iter()
        .find(|s| s.name == ".modinfo")
        .and_then(|s| elf.get(s.off..s.off.checked_add(s.sz)?))
        .map(parse_modinfo_kv)
        .unwrap_or_default();

    let mut modversions = Vec::new();
    if let Some(vsec) = sections.iter().find(|s| s.name == "__versions") {
        let crclen = if is_64 { 8usize } else { 4usize };
        let verlen = 64usize;
        if vsec.sz % verlen == 0 {
            if let Some(vdata) = elf.get(vsec.off..vsec.off.checked_add(vsec.sz)?) {
                let mut i = 0usize;
                while i + verlen <= vdata.len() {
                    let crc = if is_64 {
                        read_u64(vdata, i, le).unwrap_or(0)
                    } else {
                        read_u32(vdata, i, le).unwrap_or(0) as u64
                    };
                    if let Some(sym_bytes) = cstr_at(vdata, i + crclen) {
                        let sname = String::from_utf8_lossy(sym_bytes).into_owned();
                        if !sname.is_empty() {
                            modversions.push(ElfSym {
                                name: sname,
                                crc,
                                is_weak: false,
                            });
                        }
                    }
                    i += verlen;
                }
            }
        }
    }

    let mut exports = Vec::new();
    let mut deps = Vec::new();
    let mut visited_ver = vec![false; modversions.len()];

    if let Some(symsec) = sections.iter().find(|s| s.name == ".symtab") {
        let strsec_opt = sections
            .get(symsec.link)
            .or_else(|| sections.iter().find(|s| s.name == ".strtab"));
        if let (Some(symtab), Some(strsec)) = (
            elf.get(symsec.off..symsec.off.checked_add(symsec.sz)?),
            strsec_opt,
        ) {
            if let Some(strtab) = elf.get(strsec.off..strsec.off.checked_add(strsec.sz)?) {
                let symlen = if is_64 { 24usize } else { 16usize };
                let symcount = symtab.len() / symlen;
                for i in 1..symcount {
                    let base = i * symlen;
                    let (name_off, info, shndx, val) = if is_64 {
                        (
                            read_u32(symtab, base, le)? as usize,
                            symtab[base + 4],
                            read_u16(symtab, base + 6, le)?,
                            read_u64(symtab, base + 8, le)?,
                        )
                    } else {
                        (
                            read_u32(symtab, base, le)? as usize,
                            symtab[base + 12],
                            read_u16(symtab, base + 14, le)?,
                            read_u32(symtab, base + 4, le)? as u64,
                        )
                    };
                    let bind = info >> 4;
                    let Some(name_b) = cstr_at(strtab, name_off) else {
                        continue;
                    };
                    if name_b.is_empty() {
                        continue;
                    }
                    let name = String::from_utf8_lossy(name_b);
                    if let Some(sym_name) = name.strip_prefix("__crc_") {
                        let crc = if shndx == 0 || shndx == 0xfff1 {
                            val
                        } else if let Some(sec) = sections.get(shndx as usize) {
                            let off = sec.off.saturating_add(val as usize);
                            read_u32(elf, off, le).map(|v| v as u64).unwrap_or(u64::MAX)
                        } else {
                            u64::MAX
                        };
                        exports.push(ElfSym {
                            name: String::from(sym_name),
                            crc,
                            is_weak: bind == 2,
                        });
                    } else if shndx == 0 {
                        let mut crc = 0u64;
                        if let Some(idx) = modversions.iter().position(|v| v.name == name.as_ref()) {
                            crc = modversions[idx].crc;
                            visited_ver[idx] = true;
                        }
                        deps.push(ElfSym {
                            name: String::from(name.as_ref()),
                            crc,
                            is_weak: bind == 2,
                        });
                    }
                }
            }
        }
    }

    for (idx, mv) in modversions.iter().enumerate() {
        if !visited_ver[idx] {
            deps.push(ElfSym {
                name: mv.name.clone(),
                crc: mv.crc,
                is_weak: false,
            });
        }
    }

    if exports.is_empty() {
        if let Some(ksec) = sections.iter().find(|s| s.name == "__ksymtab_strings") {
            if let Some(kdata) = elf.get(ksec.off..ksec.off.checked_add(ksec.sz)?) {
                for rec in kdata.split(|&b| b == 0) {
                    if !rec.is_empty() {
                        exports.push(ElfSym {
                            name: String::from_utf8_lossy(rec).into_owned(),
                            crc: 0,
                            is_weak: false,
                        });
                    }
                }
            }
        }
    }

    Some(ParsedElf {
        modinfo,
        exports,
        deps,
        modversions,
    })
}

// --- Module Signature Parsing (including PKCS#7 DER) ---

struct ModSignatureInfo {
    sig_id: String,
    signer: String,
    sig_key: String,
    sig_hashalgo: String,
    signature: String,
}

fn format_hex_colon(bytes: &[u8]) -> String {
    let mut s = String::new();
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 {
            s.push(':');
        }
        s.push_str(&format!("{b:02X}"));
    }
    s
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_b = data.get(1)?;
    let (hdr_len, content_len) = if (len_b & 0x80) == 0 {
        (2usize, len_b as usize)
    } else {
        let num_octets = (len_b & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || data.len() < 2 + num_octets {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + num_octets] {
            l = (l << 8) | (b as usize);
        }
        (2 + num_octets, l)
    };
    let end = hdr_len.checked_add(content_len)?;
    let body = data.get(hdr_len..end)?;
    let rest = data.get(end..)?;
    Some((tag, body, rest))
}

fn oid_to_hash_name(oid: &[u8]) -> Option<&'static str> {
    match oid {
        [0x2b, 0x0e, 0x03, 0x02, 0x1a] => Some("sha1"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => Some("sha256"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => Some("sha384"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => Some("sha512"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04] => Some("sha224"),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05] => Some("md5"),
        _ => None,
    }
}

fn extract_cn_from_name(name_body: &[u8]) -> Option<String> {
    let mut cur = name_body;
    while !cur.is_empty() {
        let (tag, set_body, next) = read_der_tlv(cur)?;
        cur = next;
        if tag != 0x31 {
            continue;
        }
        let mut sc = set_body;
        while !sc.is_empty() {
            let (stag, seq_body, snext) = read_der_tlv(sc)?;
            sc = snext;
            if stag != 0x30 {
                continue;
            }
            let (otag, oid, vrest) = read_der_tlv(seq_body)?;
            if otag == 0x06 && oid == [0x55, 0x04, 0x03] {
                let (_, val, _) = read_der_tlv(vrest)?;
                return Some(String::from_utf8_lossy(val).into_owned());
            }
        }
    }
    None
}

fn parse_pkcs7_sig(raw: &[u8]) -> Option<(String, String, String, String)> {
    let (tag, ci_body, _) = read_der_tlv(raw)?;
    if tag != 0x30 {
        return None;
    }
    let (otag, _oid, rest) = read_der_tlv(ci_body)?;
    if otag != 0x06 {
        return None;
    }
    let (atag, a0_body, _) = read_der_tlv(rest)?;
    if atag != 0xa0 {
        return None;
    }
    let (sd_tag, sd_body, _) = read_der_tlv(a0_body)?;
    if sd_tag != 0x30 {
        return None;
    }
    // version, digestAlgorithms, encapContentInfo
    let (_, _, r1) = read_der_tlv(sd_body)?;
    let (_, _, r2) = read_der_tlv(r1)?;
    let (_, _, mut r3) = read_der_tlv(r2)?;
    // Skip optional [0] certificates and [1] crls
    while let Some((t, _, nr)) = read_der_tlv(r3) {
        if t == 0xa0 || t == 0xa1 {
            r3 = nr;
        } else {
            break;
        }
    }
    let (si_set_tag, si_set_body, _) = read_der_tlv(r3)?;
    if si_set_tag != 0x31 {
        return None;
    }
    let (si_tag, si_body, _) = read_der_tlv(si_set_body)?;
    if si_tag != 0x30 {
        return None;
    }
    // version
    let (_, _, s1) = read_der_tlv(si_body)?;
    // sid: IssuerAndSerialNumber (0x30) or SubjectKeyIdentifier ([0] IMPLICIT 0x80)
    let (sid_tag, sid_body, s2) = read_der_tlv(s1)?;
    let (signer, key_id) = if sid_tag == 0x30 {
        let (itag, issuer_body, srest) = read_der_tlv(sid_body)?;
        let signer = if itag == 0x30 {
            extract_cn_from_name(issuer_body).unwrap_or_default()
        } else {
            String::new()
        };
        let key_id = match read_der_tlv(srest) {
            Some((0x02, serial_bytes, _)) => {
                let trimmed = if serial_bytes.len() > 1 && serial_bytes[0] == 0 {
                    &serial_bytes[1..]
                } else {
                    serial_bytes
                };
                format_hex_colon(trimmed)
            }
            _ => String::new(),
        };
        (signer, key_id)
    } else if sid_tag == 0x80 {
        (String::new(), format_hex_colon(sid_body))
    } else {
        (String::new(), String::new())
    };
    // digestAlgorithm
    let (da_tag, da_body, mut s3) = read_der_tlv(s2)?;
    let hash_algo = if da_tag == 0x30 {
        if let Some((0x06, oid, _)) = read_der_tlv(da_body) {
            String::from(oid_to_hash_name(oid).unwrap_or("unknown"))
        } else {
            String::from("unknown")
        }
    } else {
        String::from("unknown")
    };
    // optional [0] signedAttrs, then signatureAlgorithm, then signature OCTET STRING
    while let Some((t, _, nr)) = read_der_tlv(s3) {
        if t == 0xa0 {
            s3 = nr;
        } else {
            break;
        }
    }
    let (_, _, s4) = read_der_tlv(s3)?;
    let sig_hex = match read_der_tlv(s4) {
        Some((0x04, sig_bytes, _)) => format_hex_colon(sig_bytes),
        _ => String::new(),
    };
    Some((signer, key_id, hash_algo, sig_hex))
}

fn parse_module_signature(data: &[u8]) -> Option<ModSignatureInfo> {
    const SIG_MAGIC: &[u8] = b"~Module signature appended~\n";
    const HASH_ALGOS: [&str; 9] = [
        "md4", "md5", "sha1", "rmd160", "sha256", "sha384", "sha512", "sha224", "sm3",
    ];
    const ID_TYPES: [&str; 3] = ["PGP", "X509", "PKCS#7"];

    if data.len() < SIG_MAGIC.len() + 12 {
        return None;
    }
    let mut size = data.len() - SIG_MAGIC.len();
    if &data[size..] != SIG_MAGIC {
        return None;
    }
    size -= 12;
    let algo = data[size];
    let hash = data[size + 1];
    let id_type = data[size + 2];
    let signer_len = data[size + 3] as usize;
    let key_id_len = data[size + 4] as usize;
    let sig_len = read_u32(data, size + 8, false)? as usize;

    if algo >= 2 || hash as usize >= HASH_ALGOS.len() || id_type as usize >= ID_TYPES.len() {
        return None;
    }
    if sig_len == 0 || size < sig_len + signer_len + key_id_len {
        return None;
    }

    let sig_start = size - sig_len;
    let sig_bytes = &data[sig_start..size];

    if id_type == 2 {
        let (signer, sig_key, sig_hashalgo, sig_hex) = parse_pkcs7_sig(sig_bytes).unwrap_or_else(|| {
            (
                String::new(),
                String::new(),
                String::from("unknown"),
                format_hex_colon(sig_bytes),
            )
        });
        return Some(ModSignatureInfo {
            sig_id: String::from(ID_TYPES[id_type as usize]),
            signer,
            sig_key,
            sig_hashalgo,
            signature: sig_hex,
        });
    }

    let key_start = sig_start - key_id_len;
    let signer_start = key_start - signer_len;
    let signer = String::from_utf8_lossy(&data[signer_start..key_start]).into_owned();
    let sig_key = format_hex_colon(&data[key_start..sig_start]);
    Some(ModSignatureInfo {
        sig_id: String::from(ID_TYPES[id_type as usize]),
        signer,
        sig_key,
        sig_hashalgo: String::from(HASH_ALGOS[hash as usize]),
        signature: format_hex_colon(sig_bytes),
    })
}

// --- kmod Binary Index Reader & Writer ---

fn read_kmod_index(data: &[u8]) -> Option<Vec<(String, Vec<(u32, String)>)>> {
    if data.len() < 12 {
        return None;
    }
    let magic = read_u32(data, 0, false)?;
    let ver = read_u32(data, 4, false)?;
    let root_desc = read_u32(data, 8, false)?;
    if magic != INDEX_MAGIC || ver != INDEX_VERSION {
        return None;
    }
    let mut results = Vec::new();
    let mut prefix = Vec::new();
    fn visit(
        data: &[u8],
        desc: u32,
        prefix: &mut Vec<u8>,
        out: &mut Vec<(String, Vec<(u32, String)>)>,
    ) -> Option<()> {
        let off = (desc & INDEX_NODE_MASK) as usize;
        let mut pos = off;
        let saved_len = prefix.len();
        if (desc & INDEX_NODE_PREFIX) != 0 {
            let s = cstr_at(data, pos)?;
            prefix.extend_from_slice(s);
            pos += s.len() + 1;
        }
        let mut children = Vec::new();
        if (desc & INDEX_NODE_CHILDS) != 0 {
            let first = *data.get(pos)?;
            let last = *data.get(pos + 1)?;
            pos += 2;
            if first <= last {
                for ch in first..=last {
                    let cdesc = read_u32(data, pos, false)?;
                    pos += 4;
                    if cdesc != 0 {
                        children.push((ch, cdesc));
                    }
                }
            }
        }
        if (desc & INDEX_NODE_VALUES) != 0 {
            let count = read_u32(data, pos, false)? as usize;
            pos += 4;
            let mut vals = Vec::with_capacity(count);
            for _ in 0..count {
                let prio = read_u32(data, pos, false)?;
                pos += 4;
                let v = cstr_at(data, pos)?;
                pos += v.len() + 1;
                vals.push((prio, String::from_utf8_lossy(v).into_owned()));
            }
            out.push((String::from_utf8_lossy(prefix).into_owned(), vals));
        }
        for (ch, cdesc) in children {
            prefix.push(ch);
            visit(data, cdesc, prefix, out)?;
            prefix.pop();
        }
        prefix.truncate(saved_len);
        Some(())
    }
    if root_desc != 0 {
        visit(data, root_desc, &mut prefix, &mut results)?;
    }
    Some(results)
}

#[derive(Default)]
struct TrieNode {
    prefix: Vec<u8>,
    values: Vec<(u32, Vec<u8>)>,
    children: BTreeMap<u8, TrieNode>,
    size: u32,
    total: u32,
}

impl TrieNode {
    fn insert(&mut self, key: &[u8], value: &[u8], priority: u32) {
        if !key.iter().all(|&b| b < 128) || !value.iter().all(|&b| b < 128) {
            return;
        }
        let mut cur = self;
        let mut i = 0usize;
        loop {
            let mut split_at = None;
            for (j, &pb) in cur.prefix.iter().enumerate() {
                if i + j >= key.len() || key[i + j] != pb {
                    split_at = Some((j, pb));
                    break;
                }
            }
            if let Some((j, ch)) = split_at {
                let tail = cur.prefix[j + 1..].to_vec();
                let mut child = TrieNode {
                    prefix: tail,
                    values: core::mem::take(&mut cur.values),
                    children: core::mem::take(&mut cur.children),
                    size: 0,
                    total: 0,
                };
                let _ = &mut child;
                cur.prefix.truncate(j);
                cur.children.insert(ch, child);
            }
            i += cur.prefix.len();
            if i == key.len() {
                let pos = cur
                    .values
                    .iter()
                    .position(|(p, _)| *p >= priority)
                    .unwrap_or(cur.values.len());
                cur.values.insert(pos, (priority, value.to_vec()));
                return;
            }
            let ch = key[i];
            if !cur.children.contains_key(&ch) {
                let mut child = TrieNode {
                    prefix: key[i + 1..].to_vec(),
                    values: vec![(priority, value.to_vec())],
                    children: BTreeMap::new(),
                    size: 0,
                    total: 0,
                };
                let _ = &mut child;
                cur.children.insert(ch, child);
                return;
            }
            cur = cur.children.get_mut(&ch).unwrap();
            i += 1;
        }
    }

    fn mask(&self) -> u32 {
        let mut m = 0u32;
        if !self.children.is_empty() {
            m |= INDEX_NODE_CHILDS;
        }
        if !self.prefix.is_empty() {
            m |= INDEX_NODE_PREFIX;
        }
        if !self.values.is_empty() {
            m |= INDEX_NODE_VALUES;
        }
        m
    }

    fn calc_size(&mut self) -> u32 {
        let mut sz = 0u32;
        let mut tot = 0u32;
        if !self.children.is_empty() {
            let first = *self.children.keys().next().unwrap();
            let last = *self.children.keys().next_back().unwrap();
            sz += 2 + ((last - first + 1) as u32) * 4;
            for child in self.children.values_mut() {
                tot += child.calc_size();
            }
        }
        if !self.prefix.is_empty() {
            sz += (self.prefix.len() + 1) as u32;
        }
        if !self.values.is_empty() {
            sz += 4;
            for (_, v) in &self.values {
                sz += 4 + (v.len() + 1) as u32;
            }
        }
        tot += sz;
        self.size = sz;
        self.total = tot;
        tot
    }

    fn write_node(&self, out: &mut Vec<u8>, mut offset: u32) -> u32 {
        if !self.prefix.is_empty() {
            out.extend_from_slice(&self.prefix);
            out.push(0);
        }
        if !self.children.is_empty() {
            let first = *self.children.keys().next().unwrap();
            let last = *self.children.keys().next_back().unwrap();
            out.push(first);
            out.push(last);
            let mut child_off_acc = offset + self.size;
            for ch in first..=last {
                if let Some(child) = self.children.get(&ch) {
                    let desc = child_off_acc | child.mask();
                    out.extend_from_slice(&desc.to_be_bytes());
                    child_off_acc += child.total;
                } else {
                    out.extend_from_slice(&0u32.to_be_bytes());
                }
            }
        }
        if !self.values.is_empty() {
            out.extend_from_slice(&(self.values.len() as u32).to_be_bytes());
            for (prio, val) in &self.values {
                out.extend_from_slice(&prio.to_be_bytes());
                out.extend_from_slice(val);
                out.push(0);
            }
        }
        if !self.children.is_empty() {
            offset += self.size;
            for child in self.children.values() {
                offset += child.write_node(out, offset);
            }
        }
        self.total
    }

    fn serialize(&mut self) -> Vec<u8> {
        self.calc_size();
        let mut out = Vec::with_capacity(12 + self.total as usize);
        let first_off = 12u32;
        out.extend_from_slice(&INDEX_MAGIC.to_be_bytes());
        out.extend_from_slice(&INDEX_VERSION.to_be_bytes());
        out.extend_from_slice(&(first_off | self.mask()).to_be_bytes());
        self.write_node(&mut out, first_off);
        out
    }
}

fn mkdir_p(sys: &mut dyn Sys, path: &str) -> Result<(), i32> {
    if path.is_empty() || path == "/" {
        return Ok(());
    }
    let mut cur = String::new();
    let abs = path.starts_with('/');
    if abs {
        cur.push('/');
    }
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        if !cur.is_empty() && !cur.ends_with('/') {
            cur.push('/');
        }
        cur.push_str(comp);
        if sys.stat(cur.as_bytes(), true).is_err() {
            match sys.mkdir(cur.as_bytes(), 0o755) {
                Ok(()) | Err(17) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn write_file_bytes(sys: &mut dyn Sys, path: &str, data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_create_mode(path.as_bytes(), 0o644, true, false)?;
    let wr = sys.write_fd(fd, data);
    let _ = sys.close_fd(fd);
    wr
}

// --- lsmod ---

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

// --- modinfo ---

fn lookup_dep_paths(sys: &dyn Sys, root: &str, norm_target: &str) -> Option<String> {
    if let Ok(dep_data) = sys.read_file(format!("{root}/modules.dep").as_bytes()) {
        for ln in String::from_utf8_lossy(&dep_data).lines() {
            if let Some(path) = ln.split(':').next().map(str::trim) {
                if !path.is_empty() && modname_from_filename(path) == norm_target {
                    return Some(join_root_rel(root, path));
                }
            }
        }
    }
    if let Ok(bin_data) = sys.read_file(format!("{root}/modules.dep.bin").as_bytes()) {
        if let Some(entries) = read_kmod_index(&bin_data) {
            for (k, vals) in entries {
                if k == norm_target {
                    if let Some((_, v)) = vals.first() {
                        if let Some(path) = v.split(':').next().map(str::trim) {
                            if !path.is_empty() {
                                return Some(join_root_rel(root, path));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn is_builtin_module(sys: &dyn Sys, root: &str, norm_target: &str) -> bool {
    if let Ok(bdata) = sys.read_file(format!("{root}/modules.builtin").as_bytes()) {
        for ln in String::from_utf8_lossy(&bdata).lines() {
            let rel = ln.trim();
            if !rel.is_empty() && modname_from_filename(rel) == norm_target {
                return true;
            }
        }
    }
    if let Ok(bin_data) = sys.read_file(format!("{root}/modules.builtin.bin").as_bytes()) {
        if let Some(entries) = read_kmod_index(&bin_data) {
            if entries.iter().any(|(k, _)| k == norm_target) {
                return true;
            }
        }
    }
    false
}

fn read_builtin_modinfo(sys: &dyn Sys, root: &str, norm_target: &str) -> Option<Vec<(String, String)>> {
    let data = sys.read_file(format!("{root}/modules.builtin.modinfo").as_bytes()).ok()?;
    let prefix = format!("{norm_target}.");
    let mut kvs = Vec::new();
    let mut found = false;
    for rec in data.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let rec_s = String::from_utf8_lossy(rec);
        if let Some(rest) = rec_s.strip_prefix(&prefix) {
            found = true;
            if let Some((k, v)) = rest.split_once('=') {
                kvs.push((String::from(k), String::from(v)));
            }
        } else if found {
            break;
        }
    }
    Some(kvs)
}

fn lookup_alias_targets(sys: &dyn Sys, root: &str, query: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let norm_query = normalize_underscores(query).unwrap_or_else(|| String::from(query));
    if let Ok(adata) = sys.read_file(format!("{root}/modules.alias").as_bytes()) {
        for ln in String::from_utf8_lossy(&adata).lines() {
            let ln = ln.trim();
            if let Some(rest) = ln.strip_prefix("alias ") {
                let mut parts = rest.split_whitespace();
                if let (Some(pat), Some(m)) = (parts.next(), parts.next()) {
                    if pat == query
                        || fnmatch_noflags(pat.as_bytes(), query.as_bytes())
                        || fnmatch_noflags(pat.as_bytes(), norm_query.as_bytes())
                    {
                        let nm = String::from_utf8_lossy(&kmod_normalize_name(m.as_bytes())).into_owned();
                        if !targets.contains(&nm) {
                            targets.push(nm);
                        }
                    }
                }
            }
        }
    }
    if targets.is_empty() {
        if let Ok(bin_data) = sys.read_file(format!("{root}/modules.alias.bin").as_bytes()) {
            if let Some(entries) = read_kmod_index(&bin_data) {
                for (pat, vals) in entries {
                    if pat == query
                        || fnmatch_noflags(pat.as_bytes(), query.as_bytes())
                        || fnmatch_noflags(pat.as_bytes(), norm_query.as_bytes())
                    {
                        for (_, m) in vals {
                            let nm = String::from_utf8_lossy(&kmod_normalize_name(m.as_bytes())).into_owned();
                            if !targets.contains(&nm) {
                                targets.push(nm);
                            }
                        }
                    }
                }
            }
        }
    }
    targets
}

fn format_modinfo_records(
    records: &[(String, String)],
    sig: Option<&ModSignatureInfo>,
    builtin_name: Option<&str>,
    filename: &str,
    field: Option<&str>,
    sep: char,
    out: &mut String,
) {
    if let Some(bname) = builtin_name {
        if field.is_none() {
            out.push_str(&format!("{:<16}{bname}{sep}", "name:"));
        } else if field == Some("name") {
            out.push_str(bname);
            out.push(sep);
        }
    }
    if field == Some("filename") {
        out.push_str(filename);
        out.push(sep);
        return;
    }
    if field.is_none() {
        out.push_str(&format!("{:<16}{filename}{sep}", "filename:"));
    }

    struct ParamInfo {
        name: String,
        desc: Option<String>,
        ptype: Option<String>,
    }
    let mut params: Vec<ParamInfo> = Vec::new();
    let mut all_kvs: Vec<(String, String)> = records.to_vec();
    if let Some(si) = sig {
        all_kvs.push((String::from("sig_id"), si.sig_id.clone()));
        all_kvs.push((String::from("signer"), si.signer.clone()));
        all_kvs.push((String::from("sig_key"), si.sig_key.clone()));
        all_kvs.push((String::from("sig_hashalgo"), si.sig_hashalgo.clone()));
        all_kvs.push((String::from("signature"), si.signature.clone()));
    }

    for (k, v) in &all_kvs {
        if field == Some("parm") {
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
            }
            continue;
        }
        if let Some(f) = field {
            if f == k {
                out.push_str(v);
                out.push(sep);
            }
            continue;
        }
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
            continue;
        }
        if sep == '\0' {
            out.push_str(&format!("{k}={v}\0"));
        } else {
            let tag = format!("{k}:");
            out.push_str(&format!("{tag:<16}{v}{sep}"));
        }
    }

    if field == Some("parm") {
        for p in params.into_iter().rev() {
            match (p.desc, p.ptype) {
                (None, Some(t)) => out.push_str(&format!("{}: ({t}){sep}", p.name)),
                (Some(d), Some(t)) => out.push_str(&format!("{}:{d} ({t}){sep}", p.name)),
                (Some(d), None) => out.push_str(&format!("{}:{d}{sep}", p.name)),
                (None, None) => {}
            }
        }
    } else if field.is_none() {
        for p in params.into_iter().rev() {
            match (p.desc, p.ptype) {
                (Some(d), Some(t)) => {
                    out.push_str(&format!("{:<16}{}:{d} ({t}){sep}", "parm:", p.name));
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
    let root = make_module_root(&basedir, "/lib/modules", &ver);

    let mut out = String::new();
    let mut had_err = false;
    for op in parsed.operands {
        let arg_s = String::from_utf8_lossy(op);
        let is_file = !modname_only && has_kmod_ext(&arg_s) && sys.stat(op, true).is_ok();
        if is_file {
            let raw = match sys.read_file(op) {
                Ok(d) => d,
                Err(_) => {
                    had_err = true;
                    emit_stderr(sys, format!("modinfo: ERROR: Module file {arg_s} not found.\n").as_bytes());
                    continue;
                }
            };
            let Some(decompressed) = maybe_decompress_ko(raw) else {
                had_err = true;
                continue;
            };
            let sig = parse_module_signature(&decompressed);
            let kvs = extract_modinfo_section(&decompressed)
                .map(parse_modinfo_kv)
                .unwrap_or_default();
            format_modinfo_records(&kvs, sig.as_ref(), None, &arg_s, field.as_deref(), sep, &mut out);
            continue;
        }

        let norm = String::from_utf8_lossy(&kmod_normalize_name(op)).into_owned();
        let mut resolved: Vec<(Option<String>, String)> = Vec::new();
        if let Some(p) = lookup_dep_paths(sys, &root, &norm) {
            resolved.push((None, p));
        } else if is_builtin_module(sys, &root, &norm) {
            resolved.push((Some(norm.clone()), String::from("(builtin)")));
        } else if !modname_only {
            for target_mod in lookup_alias_targets(sys, &root, &arg_s) {
                if let Some(p) = lookup_dep_paths(sys, &root, &target_mod) {
                    resolved.push((None, p));
                } else if is_builtin_module(sys, &root, &target_mod) {
                    resolved.push((Some(target_mod), String::from("(builtin)")));
                }
            }
        }

        if resolved.is_empty() {
            had_err = true;
            emit_stderr(sys, format!("modinfo: ERROR: Module {arg_s} not found.\n").as_bytes());
            continue;
        }

        for (bname_opt, resolved_path) in resolved {
            if let Some(bname) = bname_opt {
                if field.as_deref() == Some("filename") || field.as_deref() == Some("name") {
                    format_modinfo_records(
                        &[],
                        None,
                        Some(&bname),
                        "(builtin)",
                        field.as_deref(),
                        sep,
                        &mut out,
                    );
                    continue;
                }
                let kvs = read_builtin_modinfo(sys, &root, &bname).unwrap_or_default();
                format_modinfo_records(
                    &kvs,
                    None,
                    Some(&bname),
                    "(builtin)",
                    field.as_deref(),
                    sep,
                    &mut out,
                );
            } else {
                if field.as_deref() == Some("filename") {
                    out.push_str(&resolved_path);
                    out.push(sep);
                    continue;
                }
                let raw = match sys.read_file(resolved_path.as_bytes()) {
                    Ok(d) => d,
                    Err(_) => {
                        had_err = true;
                        emit_stderr(
                            sys,
                            format!("modinfo: ERROR: could not open {resolved_path}\n").as_bytes(),
                        );
                        continue;
                    }
                };
                let Some(decompressed) = maybe_decompress_ko(raw) else {
                    had_err = true;
                    continue;
                };
                let sig = parse_module_signature(&decompressed);
                let kvs = extract_modinfo_section(&decompressed)
                    .map(parse_modinfo_kv)
                    .unwrap_or_default();
                format_modinfo_records(
                    &kvs,
                    sig.as_ref(),
                    None,
                    &resolved_path,
                    field.as_deref(),
                    sep,
                    &mut out,
                );
            }
        }
    }

    if !out.is_empty() && write_stdout_checked(sys, prog, out.as_bytes(), 1).is_err() {
        return 1;
    }
    if had_err { 1 } else { 0 }
}

// --- modprobe ---

#[derive(Default)]
struct ModprobeConfig {
    blacklists: Vec<String>,
    install_cmds: Vec<(String, String)>,
    remove_cmds: Vec<(String, String)>,
    aliases: Vec<(String, String)>,
    options: Vec<(String, String)>,
    softdeps: Vec<(String, String)>,
    weakdeps: Vec<(String, String)>,
}

fn read_wrapped_lines(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for raw in text.lines() {
        let stripped = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(prefix) = stripped.strip_suffix('\\') {
            cur.push_str(prefix);
        } else {
            cur.push_str(stripped);
            lines.push(core::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn collect_conf_files(sys: &dyn Sys, paths: &[String]) -> Vec<String> {
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut chosen: Vec<(String, String)> = Vec::new();
    for p in paths {
        let Ok(st) = sys.stat(p.as_bytes(), true) else {
            continue;
        };
        let is_dir = (st.mode & 0o170000) == 0o040000;
        if !is_dir {
            let name = p.rsplit('/').next().unwrap_or(p);
            if seen_names.insert(String::from(name)) {
                chosen.push((String::from(name), p.clone()));
            }
            continue;
        }
        let Ok(entries) = sys.read_dir(p.as_bytes()) else {
            continue;
        };
        for (raw_name, _) in entries {
            let name = String::from_utf8_lossy(&raw_name).into_owned();
            if name.starts_with('.') || !name.ends_with(".conf") {
                continue;
            }
            let full = format!("{}/{name}", p.trim_end_matches('/'));
            if let Ok(fst) = sys.stat(full.as_bytes(), true) {
                if (fst.mode & 0o170000) == 0o040000 {
                    continue;
                }
            }
            if seen_names.insert(name.clone()) {
                chosen.push((name, full));
            }
        }
    }
    chosen.sort_by(|a, b| a.0.cmp(&b.0));
    chosen.into_iter().map(|(_, full)| full).collect()
}

fn parse_modprobe_conf_file(cfg: &mut ModprobeConfig, data: &[u8]) {
    for line in read_wrapped_lines(data) {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut sp = trimmed.splitn(2, [' ', '\t']);
        let cmd = sp.next().unwrap_or("");
        let rest = sp.next().unwrap_or("").trim_start_matches([' ', '\t']);
        match cmd {
            "alias" => {
                let mut parts = rest.split_whitespace();
                if let (Some(a), Some(m)) = (parts.next(), parts.next()) {
                    if let (Some(na), Some(nm)) = (normalize_underscores(a), normalize_underscores(m)) {
                        cfg.aliases.push((na, nm));
                    }
                }
            }
            "blacklist" => {
                if let Some(m) = rest.split_whitespace().next() {
                    if let Some(nm) = normalize_underscores(m) {
                        cfg.blacklists.push(nm);
                    }
                }
            }
            "options" => {
                let mut parts = rest.splitn(2, [' ', '\t']);
                if let (Some(m), Some(opts)) = (parts.next(), parts.next()) {
                    let opts = opts.trim_start_matches([' ', '\t']);
                    if !opts.is_empty() {
                        if let Some(nm) = normalize_underscores(m) {
                            cfg.options.push((nm, String::from(opts)));
                        }
                    }
                }
            }
            "install" => {
                let mut parts = rest.splitn(2, [' ', '\t']);
                if let (Some(m), Some(c)) = (parts.next(), parts.next()) {
                    let c = c.trim_start_matches([' ', '\t']);
                    if !c.is_empty() {
                        if let Some(nm) = normalize_underscores(m) {
                            cfg.install_cmds.push((nm, String::from(c)));
                        }
                    }
                }
            }
            "remove" => {
                let mut parts = rest.splitn(2, [' ', '\t']);
                if let (Some(m), Some(c)) = (parts.next(), parts.next()) {
                    let c = c.trim_start_matches([' ', '\t']);
                    if !c.is_empty() {
                        if let Some(nm) = normalize_underscores(m) {
                            cfg.remove_cmds.push((nm, String::from(c)));
                        }
                    }
                }
            }
            "softdep" => {
                let mut parts = rest.splitn(2, [' ', '\t']);
                if let (Some(m), Some(s)) = (parts.next(), parts.next()) {
                    let s = s.trim_start_matches([' ', '\t']);
                    if !s.is_empty() {
                        if let Some(nm) = normalize_underscores(m) {
                            cfg.softdeps.push((nm, String::from(s)));
                        }
                    }
                }
            }
            "weakdep" => {
                let mut parts = rest.splitn(2, [' ', '\t']);
                if let (Some(m), Some(w)) = (parts.next(), parts.next()) {
                    let w = w.trim_start_matches([' ', '\t']);
                    if let Some(nm) = normalize_underscores(m) {
                        let normalized_weak: Vec<&str> = w.split_whitespace().collect();
                        cfg.weakdeps.push((nm, normalized_weak.join(" ")));
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_kcmdline_into_config(cfg: &mut ModprobeConfig, buf: &[u8]) {
    #[derive(PartialEq, Eq)]
    enum State {
        Ignore,
        Modname,
        Param,
        Value,
    }
    let mut state = State::Modname;
    let mut is_quoted = false;
    let mut quote_start: Option<usize> = None;
    let mut mod_start = 0usize;
    let mut param_start = 0usize;
    let mut eq_pos: Option<usize> = None;

    let mut i = 0usize;
    while i <= buf.len() {
        let ch = if i < buf.len() { buf[i] } else { 0 };
        match ch {
            b'"' => {
                is_quoted = !is_quoted;
                if is_quoted && state == State::Modname && i == mod_start {
                    quote_start = Some(i);
                    mod_start = i + 1;
                } else if state != State::Value {
                    state = State::Ignore;
                }
            }
            0 | b' ' | b'\n' | b'\t' | 0x0b | 0x0c | b'\r' => {
                if is_quoted && state == State::Value {
                    // keep spaces inside quoted value
                } else if is_quoted {
                    state = State::Ignore;
                    is_quoted = false;
                } else if state == State::Value || state == State::Param {
                    let mod_end = param_start.saturating_sub(1);
                    if mod_end > mod_start && param_start <= i {
                        let mod_raw = &buf[mod_start..mod_end];
                        let mut param_str = String::new();
                        if let (Some(qs), Some(ep)) = (quote_start, eq_pos) {
                            if qs < mod_start && ep >= param_start && ep < i {
                                param_str.push_str(&String::from_utf8_lossy(&buf[param_start..=ep]));
                                param_str.push('"');
                                param_str.push_str(&String::from_utf8_lossy(&buf[ep + 1..i]));
                            } else {
                                param_str.push_str(&String::from_utf8_lossy(&buf[param_start..i]));
                            }
                        } else {
                            param_str.push_str(&String::from_utf8_lossy(&buf[param_start..i]));
                        }
                        let mod_s = String::from_utf8_lossy(mod_raw);
                        if mod_s == "modprobe" && param_str.starts_with("blacklist=") {
                            for item in param_str["blacklist=".len()..].split(',') {
                                if !item.is_empty() {
                                    if let Some(nm) = normalize_underscores(item) {
                                        cfg.blacklists.push(nm);
                                    }
                                }
                            }
                        } else if let Some(nm) = normalize_underscores(&mod_s) {
                            cfg.options.push((nm, param_str));
                        }
                    }
                    mod_start = i + 1;
                    state = State::Modname;
                    quote_start = None;
                    eq_pos = None;
                } else {
                    mod_start = i + 1;
                    state = State::Modname;
                    quote_start = None;
                    eq_pos = None;
                }
            }
            b'.' => {
                if state == State::Modname {
                    param_start = i + 1;
                    state = State::Param;
                } else if state == State::Param {
                    state = State::Ignore;
                }
            }
            b'=' => {
                if state == State::Param {
                    eq_pos = Some(i);
                    state = State::Value;
                } else if state == State::Modname {
                    state = State::Ignore;
                }
            }
            _ => {}
        }
        i += 1;
    }
}

fn load_modprobe_config(
    sys: &dyn Sys,
    root: &str,
    config_paths: &[String],
) -> ModprobeConfig {
    let mut cfg = ModprobeConfig::default();
    let default_dirs = [
        String::from("/etc/modprobe.d"),
        String::from("/run/modprobe.d"),
        String::from("/usr/local/lib/modprobe.d"),
        String::from("/lib/modprobe.d"),
    ];
    let search_list = if config_paths.is_empty() {
        default_dirs.as_slice()
    } else {
        config_paths
    };
    let mut files = collect_conf_files(sys, search_list);
    files.push(format!("{root}/modules.softdep"));
    files.push(format!("{root}/modules.weakdep"));
    for f in files {
        if let Ok(data) = sys.read_file(f.as_bytes()) {
            parse_modprobe_conf_file(&mut cfg, &data);
        }
    }
    if let Ok(cmdline) = sys.read_file(b"/proc/cmdline") {
        parse_kcmdline_into_config(&mut cfg, &cmdline);
    }
    cfg
}

fn format_show_config(sys: &dyn Sys, root: &str, cfg: &ModprobeConfig) -> String {
    let mut out = String::new();
    for m in &cfg.blacklists {
        out.push_str(&format!("blacklist {m}\n"));
    }
    for (m, c) in &cfg.install_cmds {
        out.push_str(&format!("install {m} {c}\n"));
    }
    for (m, c) in &cfg.remove_cmds {
        out.push_str(&format!("remove {m} {c}\n"));
    }
    for (a, m) in &cfg.aliases {
        out.push_str(&format!("alias {a} {m}\n"));
    }
    for (m, o) in &cfg.options {
        out.push_str(&format!("options {m} {o}\n"));
    }
    for (m, s) in &cfg.softdeps {
        out.push_str(&format!("softdep {m} {s}\n"));
    }
    for (m, w) in &cfg.weakdeps {
        if w.is_empty() {
            out.push_str(&format!("weakdep {m} \n"));
        } else {
            out.push_str(&format!("weakdep {m} {w}\n"));
        }
    }
    out.push_str("\n# End of configuration files. Dumping indexes now:\n\n");

    let mut alias_lines = Vec::new();
    if let Ok(adata) = sys.read_file(format!("{root}/modules.alias").as_bytes()) {
        for ln in String::from_utf8_lossy(&adata).lines() {
            if let Some(rest) = ln.strip_prefix("alias ") {
                alias_lines.push(format!("alias {rest}\n"));
            }
        }
    } else if let Ok(bin_data) = sys.read_file(format!("{root}/modules.alias.bin").as_bytes()) {
        if let Some(entries) = read_kmod_index(&bin_data) {
            for (k, vals) in entries {
                for (_, v) in vals {
                    alias_lines.push(format!("alias {k} {v}\n"));
                }
            }
        }
    }
    for ln in alias_lines {
        out.push_str(&ln);
    }

    let mut sym_lines = Vec::new();
    if let Ok(sdata) = sys.read_file(format!("{root}/modules.symbols").as_bytes()) {
        for ln in String::from_utf8_lossy(&sdata).lines() {
            if let Some(rest) = ln.strip_prefix("alias ") {
                sym_lines.push(format!("alias {rest}\n"));
            }
        }
    } else if let Ok(bin_data) = sys.read_file(format!("{root}/modules.symbols.bin").as_bytes()) {
        if let Some(entries) = read_kmod_index(&bin_data) {
            for (k, vals) in entries {
                for (_, v) in vals {
                    sym_lines.push(format!("alias {k} {v}\n"));
                }
            }
        }
    }
    for ln in sym_lines {
        out.push_str(&ln);
    }
    out
}

fn modprobe_options_for(cfg: &ModprobeConfig, modname: &str, extra: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (m, o) in &cfg.options {
        if m == modname {
            parts.push(o.clone());
        }
    }
    if !extra.is_empty() {
        parts.push(String::from(extra));
    }
    parts.join(" ")
}

fn run_modprobe(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 29] = [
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
        OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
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

    let mut show_depends = false;
    let mut dry_run = false;
    let mut resolve_alias = false;
    let mut show_config = false;
    let mut show_modversions = false;
    let mut show_exports = false;
    let mut ignore_commands = false;
    let mut use_blacklist = false;
    let mut use_all = false;
    let mut do_remove = false;
    let mut first_time = false;
    let mut quiet = false;
    let mut verbose = 0usize;
    let mut dirname = String::new();
    let mut set_ver: Option<String> = None;
    let mut config_paths: Vec<String> = Vec::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, MODPROBE_HELP),
            OptEvent::Version => return emit_out(sys, prog, KMOD_VERSION_TEXT),
            OptEvent::Option { val, arg } => match val {
                97 => use_all = true,
                114 | 256 => do_remove = true,
                257 => first_time = true,
                105 => ignore_commands = true,
                98 => use_blacklist = true,
                68 => {
                    show_depends = true;
                    dry_run = true;
                }
                110 => dry_run = true,
                82 => resolve_alias = true,
                99 => show_config = true,
                260 => show_modversions = true,
                261 => show_exports = true,
                67 => config_paths.push(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                100 => dirname = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned(),
                83 => set_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                113 => quiet = true,
                118 => verbose += 1,
                86 => return emit_out(sys, prog, KMOD_VERSION_TEXT),
                104 => return emit_out(sys, prog, MODPROBE_HELP),
                _ => {}
            },
        }
    }

    if !show_config && parsed.operands.is_empty() {
        emit_stderr(sys, b"modprobe: FATAL: missing parameters.\n");
        return 1;
    }

    let has_set_ver = set_ver.is_some();
    let ver = match set_ver {
        Some(v) => v,
        None => sys
            .uname()
            .map(|u| String::from_utf8_lossy(&u.release).into_owned())
            .unwrap_or_default(),
    };
    let root = make_module_root(&dirname, "/lib/modules", &ver);

    if show_exports || show_modversions {
        let path = parsed.operands[0];
        let Ok(raw) = sys.read_file(path) else {
            if !quiet {
                let msg = format!("modprobe: Module {} not found.\n", String::from_utf8_lossy(path));
                emit_stderr(sys, msg.as_bytes());
            }
            return 1;
        };
        let Some(elf_bytes) = maybe_decompress_ko(raw) else {
            return 1;
        };
        let Some(info) = parse_elf_info(&elf_bytes) else {
            return 1;
        };
        let list = if show_exports { &info.exports } else { &info.modversions };
        let mut out = String::new();
        for s in list {
            out.push_str(&format!("0x{:08x}\t{}\n", s.crc, s.name));
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let cfg = load_modprobe_config(sys, &root, &config_paths);
    if show_config {
        let out = format_show_config(sys, &root, &cfg);
        return emit_out(sys, prog, out.as_bytes());
    }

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
    if let Ok(bin_data) = sys.read_file(format!("{root}/modules.builtin.bin").as_bytes()) {
        if let Some(entries) = read_kmod_index(&bin_data) {
            for (k, _) in entries {
                builtin_set.insert(k);
            }
        }
    }

    let mut loaded_set: BTreeSet<String> = BTreeSet::new();
    if let Ok(pdata) = sys.read_file(b"/proc/modules") {
        for line in String::from_utf8_lossy(&pdata).lines() {
            if let Some(m) = line.split_whitespace().next() {
                loaded_set.insert(String::from_utf8_lossy(&kmod_normalize_name(m.as_bytes())).into_owned());
            }
        }
    }

    let targets: Vec<&[u8]> = if use_all {
        parsed.operands.clone()
    } else {
        vec![parsed.operands[0]]
    };
    let cli_extra = if !use_all && parsed.operands.len() > 1 {
        parsed.operands[1..]
            .iter()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect::<Vec<String>>()
            .join(" ")
    } else {
        String::new()
    };

    let mut out = String::new();
    let mut rc = 0i32;
    let do_kernel_call = !show_depends && !dry_run && dirname.is_empty() && !has_set_ver;

    for raw_op in targets {
        let raw_s = String::from_utf8_lossy(raw_op);
        if raw_s.starts_with('/') || raw_s.starts_with("./") {
            let mname = modname_from_filename(&raw_s);
            if resolve_alias {
                out.push_str(&format!("{mname}\n"));
                continue;
            }
            if sys.stat(raw_op, true).is_err() {
                if !quiet {
                    emit_stderr(sys, format!("modprobe: FATAL: Failed to get module from path {raw_s}\n").as_bytes());
                }
                rc = 1;
                continue;
            }
            let opts = modprobe_options_for(&cfg, &mname, &cli_extra);
            if show_depends || dry_run || verbose > 0 {
                if do_remove {
                    out.push_str(&format!("rmmod {mname}\n"));
                } else {
                    out.push_str(&format!("insmod {raw_s} {opts}\n"));
                }
            }
            if do_kernel_call {
                if do_remove {
                    match sys.delete_module(mname.as_bytes(), 0x800) {
                        Ok(()) => {}
                        Err(2) if !first_time => {}
                        Err(e) => {
                            if !quiet {
                                let mut msg = format!("modprobe: ERROR: could not remove '{mname}': ").into_bytes();
                                append_strerror(&mut msg, e);
                                msg.push(b'\n');
                                emit_stderr(sys, &msg);
                            }
                            rc = 1;
                        }
                    }
                } else if let Some(elf_bytes) = sys.read_file(raw_op).ok().and_then(maybe_decompress_ko) {
                    match sys.init_module(&elf_bytes, opts.as_bytes()) {
                        Ok(()) => {}
                        Err(17) if !first_time => {}
                        Err(e) => {
                            if !quiet {
                                let mut msg = format!("modprobe: ERROR: could not insert '{mname}': ").into_bytes();
                                append_strerror(&mut msg, e);
                                msg.push(b'\n');
                                emit_stderr(sys, &msg);
                            }
                            rc = 1;
                        }
                    }
                } else {
                    if !quiet {
                        emit_stderr(sys, format!("modprobe: FATAL: Failed to get module from path {raw_s}\n").as_bytes());
                    }
                    rc = 1;
                }
            }
            continue;
        }

        let norm = String::from_utf8_lossy(&kmod_normalize_name(raw_op)).into_owned();
        let mut resolved_names: Vec<String> = Vec::new();
        let mut from_alias = false;
        if dep_map.contains_key(&norm) || builtin_set.contains(&norm) {
            resolved_names.push(norm.clone());
        } else {
            for (pat, m) in &cfg.aliases {
                if pat == &norm || fnmatch_noflags(pat.as_bytes(), raw_op) || fnmatch_noflags(pat.as_bytes(), norm.as_bytes()) {
                    from_alias = true;
                    if !resolved_names.contains(m) {
                        resolved_names.push(m.clone());
                    }
                }
            }
            if resolved_names.is_empty() {
                for m in lookup_alias_targets(sys, &root, &raw_s) {
                    from_alias = true;
                    if !resolved_names.contains(&m) {
                        resolved_names.push(m);
                    }
                }
            }
        }

        if resolved_names.is_empty() {
            if !quiet {
                emit_stderr(
                    sys,
                    format!("modprobe: FATAL: Module {raw_s} not found in directory {root}\n").as_bytes(),
                );
            }
            rc = 1;
            continue;
        }

        for target in resolved_names {
            if resolve_alias {
                out.push_str(&format!("{target}\n"));
                continue;
            }
            if builtin_set.contains(&target) {
                if show_depends || verbose > 0 {
                    out.push_str(&format!("builtin {target}\n"));
                }
                continue;
            }
            if (use_blacklist || from_alias) && cfg.blacklists.contains(&target) {
                continue;
            }
            if !dep_map.contains_key(&target) {
                if from_alias && !cfg.aliases.is_empty() {
                    if !quiet {
                        emit_stderr(
                            sys,
                            format!("modprobe: FATAL: Module {target} not found in directory {root}\n").as_bytes(),
                        );
                    }
                    // When alias maps to a nonexistent module (alias-to-none), match kmod exit status
                    continue;
                }
                if !quiet {
                    emit_stderr(
                        sys,
                        format!("modprobe: FATAL: Module {raw_s} not found in directory {root}\n").as_bytes(),
                    );
                }
                rc = 1;
                continue;
            }

            if do_remove {
                let remove_cmd = if !ignore_commands {
                    cfg.remove_cmds
                        .iter()
                        .rev()
                        .find(|(rm, _)| rm == &target)
                        .map(|(_, c)| c.clone())
                } else {
                    None
                };
                if let Some(rcmd) = remove_cmd {
                    let expanded = rcmd.replace("$CMDLINE_OPTS", &cli_extra);
                    if show_depends || dry_run || verbose > 0 {
                        out.push_str(&format!("remove {expanded}\n"));
                    }
                    if do_kernel_call {
                        let cmd_rc = match sys.fork_exec_stdio(
                            b"/bin/sh",
                            &[b"sh", b"-c", expanded.as_bytes()],
                            None,
                            None,
                            false,
                            false,
                            None,
                        ) {
                            Ok((code, _, _)) => Ok(code),
                            Err(38) => match sys.run_with_timeout(
                                b"/bin/sh",
                                &[b"sh", b"-c", expanded.as_bytes()],
                                None,
                                None,
                                15,
                                true,
                                None,
                                None,
                            ) {
                                rustbox_sys::TimeoutOutcome::Exited { code, .. } => Ok(code),
                                rustbox_sys::TimeoutOutcome::Signaled { sig, .. } => Ok(128 + sig),
                                rustbox_sys::TimeoutOutcome::ExecFailed(e)
                                    | rustbox_sys::TimeoutOutcome::ForkFailed(e)
                                    | rustbox_sys::TimeoutOutcome::WaitFailed(e) => Err(e),
                            },
                            Err(e) => Err(e),
                        };
                        match cmd_rc {
                            Ok(0) => {
                                loaded_set.remove(&target);
                            }
                            Ok(code) => {
                                if !quiet {
                                    emit_stderr(
                                        sys,
                                        format!(
                                            "modprobe: ERROR: Error running remove command '{expanded}' for {target}: retcode {code}\n"
                                        )
                                        .as_bytes(),
                                    );
                                }
                                rc = 1;
                            }
                            Err(e) => {
                                if !quiet {
                                    let mut msg = format!(
                                        "modprobe: ERROR: could not run remove command for '{target}': "
                                    )
                                    .into_bytes();
                                    append_strerror(&mut msg, e);
                                    msg.push(b'\n');
                                    emit_stderr(sys, &msg);
                                }
                                rc = 1;
                            }
                        }
                    }
                    continue;
                }
                if show_depends || dry_run || verbose > 0 {
                    out.push_str(&format!("rmmod {target}\n"));
                }
                if do_kernel_call {
                    if !loaded_set.is_empty() && !loaded_set.contains(&target) {
                        if first_time {
                            if !quiet {
                                emit_stderr(
                                    sys,
                                    format!("modprobe: FATAL: Module {target} is not in kernel.\n").as_bytes(),
                                );
                            }
                            rc = 1;
                        }
                        continue;
                    }
                    match sys.delete_module(target.as_bytes(), 0x800) {
                        Ok(()) => {
                            loaded_set.remove(&target);
                        }
                        Err(2) if !first_time => {}
                        Err(e) => {
                            if !quiet {
                                let mut msg = format!("modprobe: ERROR: could not remove '{target}': ").into_bytes();
                                append_strerror(&mut msg, e);
                                msg.push(b'\n');
                                emit_stderr(sys, &msg);
                            }
                            rc = 1;
                        }
                    }
                }
                continue;
            }

            fn collect_load_order(
                m: &str,
                dep_map: &BTreeMap<String, (String, Vec<String>)>,
                path_to_mod: &BTreeMap<String, String>,
                cfg: &ModprobeConfig,
                ignore_cmds: bool,
                seen: &mut BTreeSet<String>,
                out_list: &mut Vec<(String, String, bool)>,
            ) {
                if !seen.insert(String::from(m)) {
                    return;
                }
                // Pre-softdeps
                if !ignore_cmds {
                    for (sm, spec) in &cfg.softdeps {
                        if sm == m {
                            let mut mode = "";
                            for tok in spec.split_whitespace() {
                                if tok == "pre:" || tok == "post:" {
                                    mode = tok;
                                } else if mode == "pre:" {
                                    let nt = String::from_utf8_lossy(&kmod_normalize_name(tok.as_bytes())).into_owned();
                                    collect_load_order(&nt, dep_map, path_to_mod, cfg, ignore_cmds, seen, out_list);
                                }
                            }
                        }
                    }
                }
                if let Some((rel, deps)) = dep_map.get(m) {
                    for dpath in deps.iter().rev() {
                        if let Some(dm) = path_to_mod.get(dpath) {
                            collect_load_order(dm, dep_map, path_to_mod, cfg, ignore_cmds, seen, out_list);
                        }
                    }
                    let has_install = !ignore_cmds && cfg.install_cmds.iter().any(|(im, _)| im == m);
                    out_list.push((String::from(m), rel.clone(), has_install));
                } else if !ignore_cmds && cfg.install_cmds.iter().any(|(im, _)| im == m) {
                    out_list.push((String::from(m), String::new(), true));
                }
                // Post-softdeps (weakdeps are optional and not hard-required)
                if !ignore_cmds {
                    for (sm, spec) in &cfg.softdeps {
                        if sm == m {
                            let mut mode = "";
                            for tok in spec.split_whitespace() {
                                if tok == "pre:" || tok == "post:" {
                                    mode = tok;
                                } else if mode == "post:" {
                                    let nt = String::from_utf8_lossy(&kmod_normalize_name(tok.as_bytes())).into_owned();
                                    collect_load_order(&nt, dep_map, path_to_mod, cfg, ignore_cmds, seen, out_list);
                                }
                            }
                        }
                    }
                }
            }

            let mut seen = BTreeSet::new();
            let mut load_list = Vec::new();
            collect_load_order(
                &target,
                &dep_map,
                &path_to_mod,
                &cfg,
                ignore_commands,
                &mut seen,
                &mut load_list,
            );

            if first_time && do_kernel_call && loaded_set.contains(&target) {
                if !quiet {
                    emit_stderr(
                        sys,
                        format!("modprobe: ERROR: could not insert '{target}': Module already in kernel\n").as_bytes(),
                    );
                }
                rc = 1;
                continue;
            }

            for (mname, rel, is_install) in load_list {
                if !show_depends && loaded_set.contains(&mname) {
                    continue;
                }
                let opts = if mname == target {
                    modprobe_options_for(&cfg, &mname, &cli_extra)
                } else {
                    modprobe_options_for(&cfg, &mname, "")
                };
                if is_install {
                    if let Some((_, cmd)) = cfg.install_cmds.iter().rev().find(|(im, _)| im == &mname) {
                        let expanded = cmd.replace("$CMDLINE_OPTS", &opts);
                        if show_depends || dry_run || verbose > 0 {
                            if cmd.contains("$CMDLINE_OPTS") || opts.is_empty() {
                                out.push_str(&format!("install {expanded}\n"));
                            } else {
                                out.push_str(&format!("install {cmd} {opts}\n"));
                            }
                        }
                        if do_kernel_call {
                            let cmd_rc = match sys.fork_exec_stdio(
                                b"/bin/sh",
                                &[b"sh", b"-c", expanded.as_bytes()],
                                None,
                                None,
                                false,
                                false,
                                None,
                            ) {
                                Ok((code, _, _)) => Ok(code),
                                Err(38) => match sys.run_with_timeout(
                                    b"/bin/sh",
                                    &[b"sh", b"-c", expanded.as_bytes()],
                                    None,
                                    None,
                                    15,
                                    true,
                                    None,
                                    None,
                                ) {
                                    rustbox_sys::TimeoutOutcome::Exited { code, .. } => Ok(code),
                                    rustbox_sys::TimeoutOutcome::Signaled { sig, .. } => Ok(128 + sig),
                                    rustbox_sys::TimeoutOutcome::ExecFailed(e)
                                    | rustbox_sys::TimeoutOutcome::ForkFailed(e)
                                    | rustbox_sys::TimeoutOutcome::WaitFailed(e) => Err(e),
                                },
                                Err(e) => Err(e),
                            };
                            match cmd_rc {
                                Ok(0) => {
                                    loaded_set.insert(mname);
                                }
                                Ok(code) => {
                                    if !quiet {
                                        emit_stderr(
                                            sys,
                                            format!(
                                                "modprobe: ERROR: Error running install command '{expanded}' for {mname}: retcode {code}\n"
                                            )
                                            .as_bytes(),
                                        );
                                    }
                                    rc = 1;
                                    break;
                                }
                                Err(e) => {
                                    if !quiet {
                                        let mut msg = format!(
                                            "modprobe: ERROR: could not run install command for '{mname}': "
                                        )
                                        .into_bytes();
                                        append_strerror(&mut msg, e);
                                        msg.push(b'\n');
                                        emit_stderr(sys, &msg);
                                    }
                                    rc = 1;
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    let full = join_root_rel(&root, &rel);
                    if show_depends || dry_run || verbose > 0 {
                        out.push_str(&format!("insmod {full} {opts}\n"));
                    }
                    if do_kernel_call {
                        let Some(elf_bytes) = sys.read_file(full.as_bytes()).ok().and_then(maybe_decompress_ko) else {
                            if !quiet {
                                emit_stderr(
                                    sys,
                                    format!("modprobe: FATAL: Failed to read module {full}\n").as_bytes(),
                                );
                            }
                            rc = 1;
                            break;
                        };
                        match sys.init_module(&elf_bytes, opts.as_bytes()) {
                            Ok(()) => {
                                loaded_set.insert(mname);
                            }
                            Err(17) if !first_time => {
                                loaded_set.insert(mname);
                            }
                            Err(e) => {
                                if !quiet {
                                    let mut msg = format!("modprobe: ERROR: could not insert '{mname}': ").into_bytes();
                                    append_strerror(&mut msg, e);
                                    msg.push(b'\n');
                                    emit_stderr(sys, &msg);
                                }
                                rc = 1;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if !out.is_empty() {
        let wc = emit_out(sys, prog, out.as_bytes());
        if wc != 0 {
            return wc;
        }
    }
    rc
}

// --- depmod ---

#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchType {
    Path,
    Builtin,
    External,
}

struct DepmodSearch {
    stype: SearchType,
    path: String,
}

#[derive(Default)]
struct DepmodCfg {
    kversion: String,
    dirname: String,
    outdirname: String,
    sym_prefix: Option<u8>,
    check_symvers: bool,
    print_unknown: bool,
    warn_dups: bool,
    overrides: Vec<(String, String)>, // subdir/modname (no ext)
    searches: Vec<DepmodSearch>,
    externals: Vec<String>,
    excludes: Vec<String>,
}

struct DepmodSymbol {
    owner_idx: Option<usize>,
    crc: u64,
}

struct DepmodMod {
    modname: String,
    path: String,
    relpath: Option<String>,
    uncrelpath: Option<String>,
    aliases: Vec<String>,
    softdeps: Vec<String>,
    weakdeps: Vec<String>,
    dep_syms: Vec<ElfSym>,
    deps: Vec<usize>,
    sort_idx: i32,
    dep_sort_idx: i32,
    users: usize,
}

fn is_version_number(ver: &str) -> bool {
    let mut parts = ver.split('.');
    let Some(a) = parts.next() else { return false };
    let Some(b) = parts.next() else { return false };
    !a.is_empty() && a.bytes().all(|c| c.is_ascii_digit())
        && !b.is_empty() && b.bytes().take_while(|c| c.is_ascii_digit()).count() > 0
}

fn cfg_kernel_matches(kver: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    compile_regex(pattern.as_bytes(), RegexSyntax::PosixExtended)
        .map(|re| re.has_match(kver.as_bytes()))
        .unwrap_or(false)
}

fn parse_depmod_conf(cfg: &mut DepmodCfg, data: &[u8]) {
    for line in read_wrapped_lines(data) {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(cmd) = tokens.next() else {
            continue;
        };
        match cmd {
            "search" => {
                for sp in tokens {
                    let stype = match sp {
                        "built-in" => SearchType::Builtin,
                        "external" => SearchType::External,
                        _ => SearchType::Path,
                    };
                    cfg.searches.insert(
                        0,
                        DepmodSearch {
                            stype,
                            path: if stype == SearchType::Path {
                                String::from(sp)
                            } else {
                                String::new()
                            },
                        },
                    );
                }
            }
            "override" => {
                if let (Some(modname), Some(version), Some(subdir)) =
                    (tokens.next(), tokens.next(), tokens.next())
                {
                    if cfg_kernel_matches(&cfg.kversion, version) {
                        cfg.overrides.insert(0, (format!("{subdir}/{modname}"), String::from(subdir)));
                    }
                }
            }
            "external" => {
                if let (Some(version), Some(dir)) = (tokens.next(), tokens.next()) {
                    if cfg_kernel_matches(&cfg.kversion, version) {
                        cfg.externals.insert(0, String::from(dir));
                    }
                }
            }
            "exclude" => {
                for ex in tokens {
                    cfg.excludes.push(String::from(ex));
                }
            }
            _ => {}
        }
    }
}

fn path_starts_with_dir(path: &str, prefix: &str) -> bool {
    path.len() > prefix.len()
        && path.starts_with(prefix)
        && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn is_existing_mod_higher_priority(
    cfg: &DepmodCfg,
    old_path: &str,
    old_modname: &str,
    new_path: &str,
    new_modname: &str,
) -> bool {
    let dir_prefix = format!("{}/", cfg.dirname.trim_end_matches('/'));
    let rel_old_stem = old_path.strip_prefix(&dir_prefix).map(|r| {
        let dir = r.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        if dir.is_empty() {
            String::from(old_modname)
        } else {
            format!("{dir}/{old_modname}")
        }
    });
    let rel_new_stem = new_path.strip_prefix(&dir_prefix).map(|r| {
        let dir = r.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        if dir.is_empty() {
            String::from(new_modname)
        } else {
            format!("{dir}/{new_modname}")
        }
    });

    for (ov_path, _) in &cfg.overrides {
        if rel_new_stem.as_deref() == Some(ov_path.as_str()) {
            return false;
        }
        if rel_old_stem.as_deref() == Some(ov_path.as_str()) {
            return true;
        }
    }

    let mut bprio = -1i32;
    let mut oldprio = -1i32;
    let mut newprio = -1i32;
    let mut i = 0i32;
    for se in &cfg.searches {
        match se.stype {
            SearchType::Builtin => bprio = i,
            SearchType::External => {
                for ext in &cfg.externals {
                    if path_starts_with_dir(new_path, ext) {
                        newprio = i;
                    }
                    if path_starts_with_dir(old_path, ext) {
                        oldprio = i;
                    }
                    i += 1;
                }
                continue;
            }
            SearchType::Path => {
                if let Some(rn) = new_path.strip_prefix(&dir_prefix) {
                    if path_starts_with_dir(rn, &se.path) {
                        newprio = i;
                    }
                }
                if let Some(ro) = old_path.strip_prefix(&dir_prefix) {
                    if path_starts_with_dir(ro, &se.path) {
                        oldprio = i;
                    }
                }
            }
        }
        i += 1;
    }
    if newprio < 0 {
        newprio = bprio;
    }
    if oldprio < 0 {
        oldprio = bprio;
    }
    newprio <= oldprio
}

fn scan_depmod_dir(
    sys: &dyn Sys,
    cfg: &DepmodCfg,
    dir: &str,
    by_name: &mut BTreeMap<String, String>,
) {
    let Ok(entries) = sys.read_dir(dir.as_bytes()) else {
        return;
    };
    let mut names: Vec<String> = entries
        .into_iter()
        .map(|(n, _)| String::from_utf8_lossy(&n).into_owned())
        .collect();
    names.sort();
    for name in names {
        if name == "." || name == ".." || name == "build" || name == "source" {
            continue;
        }
        if cfg.excludes.iter().any(|e| e == &name) {
            continue;
        }
        let full = format!("{}/{}", dir.trim_end_matches('/'), name);
        let Ok(st) = sys.stat(full.as_bytes(), true) else {
            continue;
        };
        if (st.mode & 0o170000) == 0o040000 {
            scan_depmod_dir(sys, cfg, &full, by_name);
        } else if (st.mode & 0o170000) == 0o100000 && has_kmod_ext(&name) {
            let mname = modname_from_filename(&name);
            if let Some(existing) = by_name.get(&mname) {
                if is_existing_mod_higher_priority(cfg, existing, &mname, &full, &mname) {
                    continue;
                }
            }
            by_name.insert(mname, full);
        }
    }
}

fn report_depmod_cycles(sys: &mut dyn Sys, mods: &[DepmodMod], users: &[usize]) {
    let mut roots: Vec<usize> = (0..mods.len()).filter(|&i| users[i] > 0).collect();
    let mut loop_set: BTreeSet<usize> = BTreeSet::new();

    while !roots.is_empty() {
        let root = roots.remove(0);
        let mut stack: Vec<(usize, Vec<usize>)> = vec![(root, vec![root])];
        let mut visited: BTreeSet<usize> = BTreeSet::new();

        while let Some((cur, path)) = stack.pop() {
            if visited.contains(&cur) && cur == root && path.len() > 1 {
                let mut cycle_names = Vec::with_capacity(path.len());
                for &idx in &path {
                    cycle_names.push(mods[idx].modname.as_str());
                    loop_set.insert(idx);
                    if let Some(pos) = roots.iter().position(|&r| r == idx) {
                        roots.remove(pos);
                    }
                }
                emit_stderr(
                    sys,
                    format!("depmod: ERROR: Cycle detected: {}\n", cycle_names.join(" -> ")).as_bytes(),
                );
                continue;
            }
            visited.insert(cur);
            if mods[cur].deps.is_empty() {
                if let Some(pos) = roots.iter().position(|&r| r == cur) {
                    roots.remove(pos);
                }
                continue;
            }
            for &dep in &mods[cur].deps {
                if dep == root {
                    let mut next_path = path.clone();
                    next_path.push(dep);
                    stack.push((dep, next_path));
                } else if let Some(cpos) = path.iter().position(|&x| x == dep) {
                    // Subcycle not involving root: report from dep..dep if not yet visited
                    let mut cycle_names = Vec::new();
                    for &idx in &path[cpos..] {
                        cycle_names.push(mods[idx].modname.as_str());
                        loop_set.insert(idx);
                        if let Some(pos) = roots.iter().position(|&r| r == idx) {
                            roots.remove(pos);
                        }
                    }
                    cycle_names.push(mods[dep].modname.as_str());
                    emit_stderr(
                        sys,
                        format!("depmod: ERROR: Cycle detected: {}\n", cycle_names.join(" -> ")).as_bytes(),
                    );
                } else if !visited.contains(&dep) {
                    let mut next_path = path.clone();
                    next_path.push(dep);
                    stack.push((dep, next_path));
                }
            }
        }
    }

    emit_stderr(
        sys,
        format!("depmod: ERROR: Found {} modules in dependency cycles!\n", loop_set.len()).as_bytes(),
    );
}

fn fill_all_deps_sorted(idx: usize, mods: &[DepmodMod], out: &mut Vec<usize>) {
    fn dfs(cur: usize, mods: &[DepmodMod], seen: &mut BTreeSet<usize>) {
        for &d in &mods[cur].deps {
            if seen.insert(d) {
                dfs(d, mods, seen);
            }
        }
    }
    let mut seen = BTreeSet::new();
    dfs(idx, mods, &mut seen);
    out.clear();
    out.extend(seen);
    out.sort_by_key(|&d| mods[d].dep_sort_idx);
}

fn mod_display_path(m: &DepmodMod) -> &str {
    m.relpath.as_deref().unwrap_or(&m.path)
}

fn resolve_abs_dir(sys: &dyn Sys, p: &str) -> String {
    if p.starts_with('/') {
        String::from(p)
    } else if let Ok(cwd) = sys.getcwd() {
        let cs = String::from_utf8_lossy(&cwd);
        format!("{}/{p}", cs.trim_end_matches('/'))
    } else {
        String::from(p)
    }
}

fn run_depmod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 17] = [
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "quick", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
        OptSpec { long: "errsyms", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "show", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "dry-run", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "symbol-prefix", short: Some(b'P'), arg_kind: OptArgKind::Required, val: b'P' as i32 },
        OptSpec { long: "config", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "warn", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
        OptSpec { long: "basedir", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
        OptSpec { long: "moduledir", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
        OptSpec { long: "outdir", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "filesyms", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
        OptSpec { long: "symvers", short: Some(b'E'), arg_kind: OptArgKind::Required, val: b'E' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "", short: None, arg_kind: OptArgKind::None, val: 0 },
    ];
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS[..16],
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => return emit_first_line_err(sys, &e.stderr),
    };

    let mut cfg = DepmodCfg::default();
    let mut show_stdout = false;
    let mut basedir = String::new();
    let mut moduledir = String::from("/lib/modules");
    let mut outdir: Option<String> = None;
    let mut config_paths: Vec<String> = Vec::new();
    let mut symvers_path: Option<String> = None;
    let mut filesyms_path: Option<String> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, DEPMOD_HELP),
            OptEvent::Version => return emit_out(sys, prog, KMOD_VERSION_TEXT),
            OptEvent::Option { val, arg } => match val {
                98 => basedir = resolve_abs_dir(sys, &String::from_utf8_lossy(arg.unwrap_or(b""))),
                109 => moduledir = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned(),
                111 => outdir = Some(resolve_abs_dir(sys, &String::from_utf8_lossy(arg.unwrap_or(b"")))),
                67 => config_paths.push(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                69 => {
                    symvers_path = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned());
                    cfg.check_symvers = true;
                }
                70 => filesyms_path = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                101 => cfg.print_unknown = true,
                110 => show_stdout = true,
                80 => {
                    let s = arg.unwrap_or(b"");
                    if s.len() != 1 {
                        emit_stderr(sys, b"depmod: CRITICAL: -P only takes a single char\n");
                        return 1;
                    }
                    cfg.sym_prefix = Some(s[0]);
                }
                119 => cfg.warn_dups = true,
                86 => return emit_out(sys, prog, KMOD_VERSION_TEXT),
                104 => return emit_out(sys, prog, DEPMOD_HELP),
                _ => {}
            },
        }
    }

    let mut op_idx = 0usize;
    let mut all_mode = true;
    if let Some(first_op) = parsed.operands.first() {
        let s = String::from_utf8_lossy(first_op);
        if !s.starts_with('/') {
            if !is_version_number(&s) {
                emit_stderr(sys, format!("depmod: ERROR: Bad version passed {s}\n").as_bytes());
                return 1;
            }
            cfg.kversion = String::from(s.as_ref());
            op_idx = 1;
            if parsed.operands.len() > 1 {
                all_mode = false;
            }
        } else {
            all_mode = false;
        }
    }
    if cfg.kversion.is_empty() {
        cfg.kversion = sys
            .uname()
            .map(|u| String::from_utf8_lossy(&u.release).into_owned())
            .unwrap_or_default();
    }

    cfg.dirname = make_module_root(&basedir, &moduledir, &cfg.kversion);
    let out_base = outdir.as_deref().unwrap_or(&basedir);
    cfg.outdirname = make_module_root(out_base, &moduledir, &cfg.kversion);

    let mut symbols: BTreeMap<String, DepmodSymbol> = BTreeMap::new();
    let add_fake_syms = |syms: &mut BTreeMap<String, DepmodSymbol>| {
        for fake in ["__this_module", "_GLOBAL_OFFSET_TABLE_", "TOC."] {
            syms.entry(String::from(fake)).or_insert(DepmodSymbol {
                owner_idx: None,
                crc: 0,
            });
        }
    };
    if let Some(ref spath) = symvers_path {
        let Ok(sdata) = sys.read_file(spath.as_bytes()) else {
            emit_stderr(sys, format!("depmod: CRITICAL: could not load {spath}\n").as_bytes());
            return 1;
        };
        for line in String::from_utf8_lossy(&sdata).lines() {
            let mut cols = line.split_whitespace();
            if let (Some(ver), Some(sym), Some(where_)) = (cols.next(), cols.next(), cols.next()) {
                if where_ == "vmlinux" {
                    let crc = u64::from_str_radix(ver.trim_start_matches("0x"), 16).unwrap_or(0);
                    symbols.insert(
                        String::from(sym),
                        DepmodSymbol { owner_idx: None, crc },
                    );
                }
            }
        }
        add_fake_syms(&mut symbols);
    } else if let Some(ref fpath) = filesyms_path {
        let Ok(fdata) = sys.read_file(fpath.as_bytes()) else {
            emit_stderr(sys, format!("depmod: CRITICAL: could not load {fpath}\n").as_bytes());
            return 1;
        };
        for line in String::from_utf8_lossy(&fdata).lines() {
            let mut cols = line.split_whitespace();
            let _ = cols.next();
            let _ = cols.next();
            if let Some(mut sym) = cols.next() {
                if let Some(p) = cfg.sym_prefix {
                    if sym.as_bytes().first() == Some(&p) {
                        sym = &sym[1..];
                    }
                }
                if let Some(rest) = sym.strip_prefix("__ksymtab_") {
                    symbols.insert(
                        String::from(rest),
                        DepmodSymbol { owner_idx: None, crc: 0 },
                    );
                }
            }
        }
        add_fake_syms(&mut symbols);
    }

    let mut path_map: BTreeMap<String, String> = BTreeMap::new();
    if all_mode {
        let default_cfgs = [
            String::from("/etc/depmod.d"),
            String::from("/run/depmod.d"),
            String::from("/usr/local/lib/depmod.d"),
            String::from("/lib/depmod.d"),
        ];
        let search_cfgs = if config_paths.is_empty() {
            default_cfgs.as_slice()
        } else {
            config_paths.as_slice()
        };
        for cf in collect_conf_files(sys, search_cfgs) {
            if let Ok(cdata) = sys.read_file(cf.as_bytes()) {
                parse_depmod_conf(&mut cfg, &cdata);
            }
        }
        if cfg.searches.is_empty() {
            cfg.searches.push(DepmodSearch {
                stype: SearchType::Path,
                path: String::from("updates"),
            });
        }
        if sys.stat(cfg.dirname.as_bytes(), true).is_err() {
            emit_stderr(
                sys,
                format!("depmod: ERROR: could not open directory {}\n", cfg.dirname).as_bytes(),
            );
            return 1;
        }
        scan_depmod_dir(sys, &cfg, &cfg.dirname, &mut path_map);
        for ext in &cfg.externals {
            scan_depmod_dir(sys, &cfg, ext, &mut path_map);
        }
    } else {
        for op in &parsed.operands[op_idx..] {
            let p = String::from_utf8_lossy(op).into_owned();
            if !p.starts_with('/') {
                emit_stderr(sys, format!("depmod: CRITICAL: {p}: not absolute path.\n").as_bytes());
                return 1;
            }
            path_map.insert(modname_from_filename(&p), p);
        }
    }

    let dir_prefix = format!("{}/", cfg.dirname.trim_end_matches('/'));
    let mut mods: Vec<DepmodMod> = Vec::with_capacity(path_map.len());
    for (idx, (mname, full_path)) in path_map.into_iter().enumerate() {
        let relpath = full_path.strip_prefix(&dir_prefix).map(String::from);
        let uncrelpath = relpath.as_deref().map(uncompress_relpath);
        mods.push(DepmodMod {
            modname: mname,
            path: full_path,
            relpath,
            uncrelpath,
            aliases: Vec::new(),
            softdeps: Vec::new(),
            weakdeps: Vec::new(),
            dep_syms: Vec::new(),
            deps: Vec::new(),
            sort_idx: (idx + 1) as i32,
            dep_sort_idx: i32::MAX,
            users: 0,
        });
    }

    // Sort by modules.order
    if let Ok(odata) = sys.read_file(format!("{}/modules.order", cfg.dirname).as_bytes()) {
        let mut by_uncrel: BTreeMap<String, usize> = BTreeMap::new();
        for (i, m) in mods.iter().enumerate() {
            if let Some(ref ur) = m.uncrelpath {
                by_uncrel.insert(ur.clone(), i);
            }
        }
        let mut order_val = -(mods.len() as i32);
        for ln in String::from_utf8_lossy(&odata).lines() {
            let trimmed = ln.trim_end_matches('\r');
            if let Some(&mi) = by_uncrel.get(trimmed) {
                if mods[mi].sort_idx >= 0 {
                    mods[mi].sort_idx = order_val;
                    order_val += 1;
                }
            }
        }
        mods.sort_by_key(|m| m.sort_idx);
    }

    // Load symbols and modinfo from each module
    for idx in 0..mods.len() {
        let path = mods[idx].path.clone();
        let Ok(raw) = sys.read_file(path.as_bytes()) else {
            continue;
        };
        let Some(elf_bytes) = maybe_decompress_ko(raw) else {
            continue;
        };
        let Some(elf) = parse_elf_info(&elf_bytes) else {
            continue;
        };
        for es in elf.exports {
            let mut sname = es.name.as_str();
            if let Some(p) = cfg.sym_prefix {
                if sname.as_bytes().first() == Some(&p) {
                    sname = &sname[1..];
                }
            }
            symbols.insert(
                String::from(sname),
                DepmodSymbol {
                    owner_idx: Some(idx),
                    crc: es.crc,
                },
            );
        }
        for (k, v) in elf.modinfo {
            match k.as_str() {
                "alias" => mods[idx].aliases.push(v),
                "softdep" => mods[idx].softdeps.push(v),
                "weakdep" => mods[idx].weakdeps.push(v),
                _ => {}
            }
        }
        mods[idx].dep_syms = elf.deps;
    }

    // Resolve dependencies
    for idx in 0..mods.len() {
        let dep_syms = core::mem::take(&mut mods[idx].dep_syms);
        for ds in dep_syms {
            let mut sname = ds.name.as_str();
            if let Some(rest) = sname.strip_prefix('.') {
                sname = rest;
            }
            if let Some(p) = cfg.sym_prefix {
                if sname.as_bytes().first() == Some(&p) {
                    sname = &sname[1..];
                }
            }
            let Some(sym) = symbols.get(sname) else {
                if cfg.print_unknown && !ds.is_weak {
                    emit_stderr(
                        sys,
                        format!("depmod: WARNING: {} needs unknown symbol {sname}\n", mods[idx].path).as_bytes(),
                    );
                }
                continue;
            };
            if cfg.check_symvers && sym.crc != ds.crc && !ds.is_weak && cfg.print_unknown {
                emit_stderr(
                    sys,
                    format!(
                        "depmod: WARNING: {} disagrees about version of symbol {sname}\n",
                        mods[idx].path
                    )
                    .as_bytes(),
                );
            }
            if let Some(owner) = sym.owner_idx {
                if !mods[idx].deps.contains(&owner) {
                    mods[idx].deps.push(owner);
                    mods[owner].users += 1;
                }
            }
        }
    }

    // Topological sort and cycle detection
    let n_mods = mods.len();
    let mut users: Vec<usize> = mods.iter().map(|m| m.users).collect();
    let mut roots: Vec<usize> = (0..n_mods).filter(|&i| users[i] == 0).collect();
    let mut n_sorted = 0i32;

    while let Some(src) = roots.pop() {
        mods[src].dep_sort_idx = n_sorted;
        n_sorted += 1;
        for i in 0..mods[src].deps.len() {
            let dst = mods[src].deps[i];
            if users[dst] > 0 {
                users[dst] -= 1;
                if users[dst] == 0 {
                    roots.push(dst);
                }
            }
        }
    }

    if (n_sorted as usize) < n_mods {
        report_depmod_cycles(sys, &mods, &users);
        return 1;
    }

    let order_map: Vec<i32> = mods.iter().map(|m| m.dep_sort_idx).collect();
    for m in &mut mods {
        m.deps.sort_by_key(|&d| order_map[d]);
    }

    // Build output files
    let mut deps_txt = String::new();
    let mut deps_bin = TrieNode::default();
    let mut all_deps_buf = Vec::new();
    for i in 0..n_mods {
        let p = mod_display_path(&mods[i]);
        let mut line = String::from(p);
        line.push(':');
        if !mods[i].deps.is_empty() {
            fill_all_deps_sorted(i, &mods, &mut all_deps_buf);
            for &d in &all_deps_buf {
                line.push(' ');
                line.push_str(mod_display_path(&mods[d]));
            }
        }
        deps_bin.insert(mods[i].modname.as_bytes(), line.as_bytes(), i as u32);
        deps_txt.push_str(&line);
        deps_txt.push('\n');
    }

    let mut alias_txt = String::from("# Aliases extracted from modules themselves.\n");
    let mut alias_bin = TrieNode::default();
    for (i, m) in mods.iter().enumerate() {
        for a in &m.aliases {
            alias_txt.push_str(&format!("alias {a} {}\n", m.modname));
            if let Some(na) = normalize_underscores(a) {
                alias_bin.insert(na.as_bytes(), m.modname.as_bytes(), i as u32);
            }
        }
    }

    let mut softdep_txt = String::from("# Soft dependencies extracted from modules themselves.\n");
    let mut weakdep_txt = String::from("# Weak dependencies extracted from modules themselves.\n");
    for m in &mods {
        for s in &m.softdeps {
            softdep_txt.push_str(&format!("softdep {} {s}\n", m.modname));
        }
        for w in &m.weakdeps {
            weakdep_txt.push_str(&format!("weakdep {} {w}\n", m.modname));
        }
    }

    let mut symbols_txt = String::from("# Aliases for symbols, used by symbol_request().\n");
    let mut symbols_bin = TrieNode::default();
    for (sname, sym) in &symbols {
        if let Some(owner) = sym.owner_idx {
            let mname = &mods[owner].modname;
            symbols_txt.push_str(&format!("alias symbol:{sname} {mname}\n"));
            symbols_bin.insert(
                format!("symbol:{sname}").as_bytes(),
                mname.as_bytes(),
                owner as u32,
            );
        }
    }

    let mut devname_txt = String::new();
    for m in &mods {
        let mut devname: Option<&str> = None;
        let mut devtype: Option<(&str, u32, u32)> = None;
        for a in &m.aliases {
            if let Some(rest) = a.strip_prefix("devname:") {
                devname = Some(rest);
            } else if let Some(rest) = a.strip_prefix("char-major-") {
                if let Some((maj, min)) = rest.split_once('-') {
                    if let (Ok(mj), Ok(mn)) = (maj.parse(), min.parse()) {
                        devtype = Some(("c", mj, mn));
                    }
                }
            } else if let Some(rest) = a.strip_prefix("block-major-") {
                if let Some((maj, min)) = rest.split_once('-') {
                    if let (Ok(mj), Ok(mn)) = (maj.parse(), min.parse()) {
                        devtype = Some(("b", mj, mn));
                    }
                }
            }
        }
        if let (Some(dn), Some((dt, mj, mn))) = (devname, devtype) {
            if devname_txt.is_empty() {
                devname_txt.push_str("# Device nodes to trigger on-demand module loading.\n");
            }
            devname_txt.push_str(&format!("{} {dn} {dt}{mj}:{mn}\n", m.modname));
        }
    }

    if show_stdout {
        let mut combined = String::new();
        combined.push_str(&deps_txt);
        combined.push_str(&alias_txt);
        combined.push_str(&softdep_txt);
        combined.push_str(&weakdep_txt);
        combined.push_str(&symbols_txt);
        combined.push_str(&devname_txt);
        return emit_out(sys, prog, combined.as_bytes());
    }

    if mkdir_p(sys, &cfg.outdirname).is_err() {
        emit_stderr(
            sys,
            format!("depmod: CRITICAL: could not create directory {}\n", cfg.outdirname).as_bytes(),
        );
        return 1;
    }

    let mut builtin_bin = TrieNode::default();
    if let Ok(bdata) = sys.read_file(format!("{}/modules.builtin", cfg.dirname).as_bytes()) {
        for ln in String::from_utf8_lossy(&bdata).lines() {
            let trimmed = ln.trim();
            if !trimmed.is_empty() && trimmed.as_bytes()[0].is_ascii_alphabetic() {
                builtin_bin.insert(modname_from_filename(trimmed).as_bytes(), b"", 0);
            }
        }
    }
    let mut builtin_alias_bin = TrieNode::default();
    if let Ok(bmdata) = sys.read_file(format!("{}/modules.builtin.modinfo", cfg.dirname).as_bytes()) {
        for rec in bmdata.split(|&b| b == 0) {
            let rec_s = String::from_utf8_lossy(rec);
            if let Some((mname, rest)) = rec_s.split_once('.') {
                if let Some((k, v)) = rest.split_once('=') {
                    if k == "alias" {
                        if let Some(na) = normalize_underscores(v) {
                            builtin_alias_bin.insert(na.as_bytes(), mname.as_bytes(), 0);
                        }
                    }
                }
            }
        }
    }

    let out_files: [(&str, Vec<u8>); 11] = [
        ("modules.dep", deps_txt.into_bytes()),
        ("modules.dep.bin", deps_bin.serialize()),
        ("modules.alias", alias_txt.into_bytes()),
        ("modules.alias.bin", alias_bin.serialize()),
        ("modules.softdep", softdep_txt.into_bytes()),
        ("modules.weakdep", weakdep_txt.into_bytes()),
        ("modules.symbols", symbols_txt.into_bytes()),
        ("modules.symbols.bin", symbols_bin.serialize()),
        ("modules.builtin.bin", builtin_bin.serialize()),
        ("modules.builtin.alias.bin", builtin_alias_bin.serialize()),
        ("modules.devname", devname_txt.into_bytes()),
    ];

    for (name, bytes) in out_files {
        let full = format!("{}/{name}", cfg.outdirname.trim_end_matches('/'));
        if write_file_bytes(sys, &full, &bytes).is_err() {
            emit_stderr(
                sys,
                format!("depmod: ERROR: Could not write index '{name}'\n").as_bytes(),
            );
            return 1;
        }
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
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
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

fn run_insmod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 5] = [
        OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "syslog", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    ];
    let ops = match run_simple_help_ver(prog, args, &SPECS, INSMOD_HELP, sys) {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    if ops.is_empty() {
        emit_stderr(sys, b"insmod: ERROR: missing filename.\n");
        return 1;
    }
    let filename = &ops[0];
    let params = if ops.len() > 1 {
        ops[1..]
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect::<Vec<String>>()
            .join(" ")
    } else {
        String::new()
    };
    let raw = if filename.as_slice() == b"-" {
        match read_all_stdin(sys) {
            Ok(b) => b,
            Err(e) => {
                let mut msg = b"insmod: ERROR: could not load module from stdin: ".to_vec();
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    } else {
        match sys.read_file(filename) {
            Ok(b) => b,
            Err(e) => {
                let mut msg = format!(
                    "insmod: ERROR: could not load module {}: ",
                    String::from_utf8_lossy(filename)
                )
                .into_bytes();
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    };
    let Some(elf_bytes) = maybe_decompress_ko(raw) else {
        emit_stderr(
            sys,
            format!(
                "insmod: ERROR: could not insert module {}: Invalid module format\n",
                String::from_utf8_lossy(filename)
            )
            .as_bytes(),
        );
        return 1;
    };
    match sys.init_module(&elf_bytes, params.as_bytes()) {
        Ok(()) => 0,
        Err(e) => {
            let mut msg = format!(
                "insmod: ERROR: could not insert module {}: ",
                String::from_utf8_lossy(filename)
            )
            .into_bytes();
            append_strerror(&mut msg, e);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            1
        }
    }
}

fn run_rmmod(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 6] = [
        OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "wait", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
        OptSpec { long: "syslog", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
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
    let mut force = false;
    let mut wait = false;
    for ev in parsed.events {
        match ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                return emit_out(sys, prog, RMMOD_HELP);
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                return emit_out(sys, prog, KMOD_VERSION_TEXT);
            }
            OptEvent::Option { val: 102, .. } => force = true,
            OptEvent::Option { val: 119, .. } => wait = true,
            _ => {}
        }
    }
    if parsed.operands.is_empty() {
        emit_stderr(sys, b"rmmod: ERROR: missing module name.\n");
        return 1;
    }
    let mut flags: u32 = if wait { 0 } else { 0x800 };
    if force {
        flags |= 0x200;
    }
    let mut rc = 0;
    for op in parsed.operands {
        let s = String::from_utf8_lossy(op);
        let name = if s.contains('/')
            || s.ends_with(".ko")
            || s.ends_with(".ko.gz")
            || s.ends_with(".ko.xz")
            || s.ends_with(".ko.zst")
        {
            modname_from_filename(&s)
        } else {
            String::from_utf8_lossy(&kmod_normalize_name(op)).into_owned()
        };
        if let Err(e) = sys.delete_module(name.as_bytes(), flags) {
            if e == 2 {
                emit_stderr(
                    sys,
                    format!("rmmod: ERROR: Module {name} is not currently loaded\n").as_bytes(),
                );
            } else {
                let mut msg = format!("rmmod: ERROR: Module {name}: ").into_bytes();
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
            }
            rc = 1;
        }
    }
    rc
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::{FileStat, UtsName};

    fn make_sys(release: &str) -> MockSys {
        let mut sys = MockSys::default();
        sys.utsname = Some(UtsName {
            sysname: b"Linux".to_vec(),
            nodename: b"node".to_vec(),
            release: release.as_bytes().to_vec(),
            version: b"#1".to_vec(),
            machine: b"x86_64".to_vec(),
        });
        sys
    }

    fn reg_stat(size: i64) -> FileStat {
        FileStat {
            mode: 0o100644,
            size,
            ..FileStat::default()
        }
    }

    fn dir_stat() -> FileStat {
        FileStat {
            mode: 0o040755,
            ..FileStat::default()
        }
    }

    /// Build a minimal valid ELF64 little-endian object with `.modinfo`, `.strtab`, and `.symtab`.
    fn build_test_ko(modinfo_entries: &[&str], exports: &[&str], imports: &[&str]) -> Vec<u8> {
        let mut shstrtab = Vec::from(b"\0.modinfo\0.strtab\0.symtab\0.shstrtab\0".as_slice());
        let _ = &mut shstrtab;

        let mut modinfo = Vec::new();
        for e in modinfo_entries {
            modinfo.extend_from_slice(e.as_bytes());
            modinfo.push(0);
        }

        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24]; // STN_UNDEF
        for &exp in exports {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(b"__crc_");
            strtab.extend_from_slice(exp.as_bytes());
            strtab.push(0);
            let mut sym = [0u8; 24];
            sym[0..4].copy_from_slice(&off.to_le_bytes());
            sym[4] = 0x10; // STB_GLOBAL
            sym[6..8].copy_from_slice(&0xfff1u16.to_le_bytes()); // SHN_ABS
            sym[8..16].copy_from_slice(&0x1234_5678u64.to_le_bytes());
            symtab.extend_from_slice(&sym);
        }
        for &imp in imports {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(imp.as_bytes());
            strtab.push(0);
            let mut sym = [0u8; 24];
            sym[0..4].copy_from_slice(&off.to_le_bytes());
            sym[4] = 0x10; // STB_GLOBAL
            sym[6..8].copy_from_slice(&0u16.to_le_bytes()); // SHN_UNDEF
            symtab.extend_from_slice(&sym);
        }

        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[6] = 1;
        buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64

        let modinfo_off = buf.len() as u64;
        buf.extend_from_slice(&modinfo);
        let strtab_off = buf.len() as u64;
        buf.extend_from_slice(&strtab);
        let symtab_off = buf.len() as u64;
        buf.extend_from_slice(&symtab);
        let shstrtab_off = buf.len() as u64;
        buf.extend_from_slice(&shstrtab);

        let shoff = buf.len() as u64;
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&4u16.to_le_bytes()); // e_shstrndx

        let push_sh = |b: &mut Vec<u8>, name: u32, stype: u32, off: u64, sz: u64, link: u32| {
            let mut sh = [0u8; 64];
            sh[0..4].copy_from_slice(&name.to_le_bytes());
            sh[4..8].copy_from_slice(&stype.to_le_bytes());
            sh[24..32].copy_from_slice(&off.to_le_bytes());
            sh[32..40].copy_from_slice(&sz.to_le_bytes());
            sh[40..44].copy_from_slice(&link.to_le_bytes());
            b.extend_from_slice(&sh);
        };
        push_sh(&mut buf, 0, 0, 0, 0, 0);
        push_sh(&mut buf, 1, 1, modinfo_off, modinfo.len() as u64, 0);
        push_sh(&mut buf, 10, 3, strtab_off, strtab.len() as u64, 0);
        push_sh(&mut buf, 18, 2, symtab_off, symtab.len() as u64, 2);
        push_sh(&mut buf, 26, 3, shstrtab_off, shstrtab.len() as u64, 0);
        buf
    }

    fn add_mock_file(sys: &mut MockSys, path: &str, data: Vec<u8>) {
        let len = data.len() as i64;
        sys.files.insert(path.as_bytes().to_vec(), data);
        sys.stats.insert(path.as_bytes().to_vec(), reg_stat(len));
    }

    #[test]
    fn test_depmod_detect_loop_fails_nonzero() {
        let mut sys = make_sys("4.4.4");
        sys.dirs.push(b"/lib/modules/4.4.4".to_vec());
        sys.stats.insert(b"/lib/modules/4.4.4".to_vec(), dir_stat());
        sys.dirs.push(b"/lib/modules/4.4.4/kernel".to_vec());
        sys.stats.insert(b"/lib/modules/4.4.4/kernel".to_vec(), dir_stat());

        let ko_a = build_test_ko(&["license=GPL"], &["sym_a"], &["sym_b"]);
        let ko_b = build_test_ko(&["license=GPL"], &["sym_b"], &["sym_a"]);
        add_mock_file(&mut sys, "/lib/modules/4.4.4/kernel/mod-loop-a.ko", ko_a);
        add_mock_file(&mut sys, "/lib/modules/4.4.4/kernel/mod-loop-b.ko", ko_b);

        let rc = run(b"depmod", &[], &mut sys);
        assert_ne!(rc, 0);
        let err = String::from_utf8_lossy(&sys.stderr);
        assert!(err.contains("Cycle detected:"), "stderr was: {err}");
        assert!(err.contains("Found 2 modules in dependency cycles!"), "stderr was: {err}");
    }

    #[test]
    fn test_depmod_outdir_and_weakdep() {
        let mut sys = make_sys("4.4.4");
        sys.dirs.push(b"/lib/modules/4.4.4".to_vec());
        sys.stats.insert(b"/lib/modules/4.4.4".to_vec(), dir_stat());
        sys.dirs.push(b"/lib/modules/4.4.4/kernel".to_vec());
        sys.stats.insert(b"/lib/modules/4.4.4/kernel".to_vec(), dir_stat());

        let ko_base = build_test_ko(&["license=GPL", "alias=pci:v0001"], &["base_fn"], &[]);
        let ko_weak = build_test_ko(&["license=GPL", "weakdep=mod-simple"], &[], &["base_fn"]);
        add_mock_file(&mut sys, "/lib/modules/4.4.4/kernel/mod-base.ko", ko_base);
        add_mock_file(&mut sys, "/lib/modules/4.4.4/kernel/mod-weak.ko", ko_weak);

        let rc = run(b"depmod", &[b"--outdir", b"/outdir/"], &mut sys);
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&sys.stderr));

        let dep = String::from_utf8_lossy(
            sys.files.get(b"/outdir/lib/modules/4.4.4/modules.dep".as_slice()).unwrap(),
        );
        assert!(dep.contains("kernel/mod-base.ko:\n"));
        assert!(dep.contains("kernel/mod-weak.ko: kernel/mod-base.ko\n"));

        let alias = String::from_utf8_lossy(
            sys.files.get(b"/outdir/lib/modules/4.4.4/modules.alias".as_slice()).unwrap(),
        );
        assert!(alias.contains("alias pci:v0001 mod_base\n"));

        let weak = String::from_utf8_lossy(
            sys.files.get(b"/outdir/lib/modules/4.4.4/modules.weakdep".as_slice()).unwrap(),
        );
        assert_eq!(
            weak,
            "# Weak dependencies extracted from modules themselves.\nweakdep mod_weak mod-simple\n"
        );
    }

    #[test]
    fn test_modinfo_fields_signature_and_builtin() {
        let mut sys = make_sys("6.11.0");
        let mut ko = build_test_ko(
            &[
                "license=GPL",
                "description=Simple module",
                "author=Alice",
                "alias=pci:v1234",
                "depends=foo,bar",
                "weakdep=mod-extra",
                "vermagic=6.11.0 SMP mod_unload ",
                "parm=debug:Enable debug",
                "parmtype=debug:int",
            ],
            &[],
            &[],
        );
        // Append a legacy SHA256 module signature
        let signer = b"Test Signer";
        let key_id = [0xAAu8, 0xBB, 0xCC];
        let sig_body = [0x11u8, 0x22];
        ko.extend_from_slice(signer);
        ko.extend_from_slice(&key_id);
        ko.extend_from_slice(&sig_body);
        ko.extend_from_slice(&[
            1, // RSA
            4, // SHA256
            1, // X509
            signer.len() as u8,
            key_id.len() as u8,
            0, 0, 0,
        ]);
        ko.extend_from_slice(&(sig_body.len() as u32).to_be_bytes());
        ko.extend_from_slice(b"~Module signature appended~\n");
        add_mock_file(&mut sys, "/mod-test.ko", ko);

        let rc = run(b"modinfo", &[b"/mod-test.ko"], &mut sys);
        assert_eq!(rc, 0);
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("filename:       /mod-test.ko\n"));
        assert!(out.contains("license:        GPL\n"));
        assert!(out.contains("description:    Simple module\n"));
        assert!(out.contains("author:         Alice\n"));
        assert!(out.contains("alias:          pci:v1234\n"));
        assert!(out.contains("depends:        foo,bar\n"));
        assert!(out.contains("weakdep:        mod-extra\n"));
        assert!(out.contains("vermagic:       6.11.0 SMP mod_unload \n"));
        assert!(out.contains("signer:         Test Signer\n"));
        assert!(out.contains("sig_key:        AA:BB:CC\n"));
        assert!(out.contains("sig_hashalgo:   sha256\n"));
        assert!(out.contains("parm:           debug:Enable debug (int)\n"));

        // Builtin module via modules.builtin.bin + modules.builtin.modinfo
        let mut btree = TrieNode::default();
        btree.insert(b"intel_uncore", b"", 0);
        add_mock_file(&mut sys, "/lib/modules/6.11.0/modules.builtin.bin", btree.serialize());
        let mut modinfo_raw = Vec::new();
        for rec in [
            "intel_uncore.license=GPL",
            "intel_uncore.file=arch/x86/events/intel/intel-uncore",
            "intel_uncore.description=Intel uncore",
        ] {
            modinfo_raw.extend_from_slice(rec.as_bytes());
            modinfo_raw.push(0);
        }
        add_mock_file(&mut sys, "/lib/modules/6.11.0/modules.builtin.modinfo", modinfo_raw);

        sys.stdout.clear();
        let rc2 = run(b"modinfo", &[b"intel_uncore"], &mut sys);
        assert_eq!(rc2, 0);
        let out2 = String::from_utf8_lossy(&sys.stdout);
        assert!(out2.contains("name:           intel_uncore\n"));
        assert!(out2.contains("filename:       (builtin)\n"));
        assert!(out2.contains("license:        GPL\n"));
        assert!(out2.contains("description:    Intel uncore\n"));
    }

    #[test]
    fn test_modprobe_show_depends_and_config_weakdep() {
        let mut sys = make_sys("4.4.4");
        add_mock_file(
            &mut sys,
            "/lib/modules/4.4.4/modules.dep",
            b"kernel/mod-b.ko:\nkernel/mod-a.ko: kernel/mod-b.ko\n".to_vec(),
        );
        add_mock_file(
            &mut sys,
            "/lib/modules/4.4.4/modules.weakdep",
            b"weakdep mod_a mod-simple\n".to_vec(),
        );
        add_mock_file(
            &mut sys,
            "/proc/cmdline",
            b"mod_a.foo \"parport.dyndbg=file a +p\" modprobe.blacklist=bad1,bad2".to_vec(),
        );

        let rc = run(b"modprobe", &[b"--show-depends", b"mod-a"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(
            String::from_utf8_lossy(&sys.stdout),
            "insmod /lib/modules/4.4.4/kernel/mod-b.ko \ninsmod /lib/modules/4.4.4/kernel/mod-a.ko foo\n"
        );

        sys.stdout.clear();
        let rc_c = run(b"modprobe", &[b"-c"], &mut sys);
        assert_eq!(rc_c, 0);
        let out_c = String::from_utf8_lossy(&sys.stdout);
        assert!(out_c.contains("blacklist bad1\n"));
        assert!(out_c.contains("blacklist bad2\n"));
        assert!(out_c.contains("options mod_a foo\n"));
        assert!(out_c.contains("options parport dyndbg=\"file a +p\"\n"));
        assert!(out_c.contains("weakdep mod_a mod-simple\n"));
    }

    #[test]
    fn test_modprobe_show_exports_and_modinfo_sig_fields_pkcs7() {
        let mut sys = make_sys("6.11.0");
        let ko = build_test_ko(
            &["license=GPL", "vermagic=6.11.0 SMP mod_unload "],
            &["foo_sym", "bar_sym"],
            &[],
        );
        add_mock_file(&mut sys, "/tmp/exp.ko", ko.clone());

        let rc_exp = run(b"modprobe", &[b"--show-exports", b"/tmp/exp.ko"], &mut sys);
        assert_eq!(rc_exp, 0);
        let exp_out = String::from_utf8_lossy(&sys.stdout);
        assert_eq!(exp_out, "0x12345678\tfoo_sym\n0x12345678\tbar_sym\n");

        sys.stdout.clear();
        sys.stderr.clear();
        assert_eq!(
            run(b"modprobe", &[b"--show-exports", b"/tmp/missing.ko"], &mut sys),
            1
        );

        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        }

        let make_pkcs7_ko = |sid: Vec<u8>| {
            let ver = tlv(0x02, &[1]);
            let sha256_alg = tlv(
                0x30,
                &tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
            );
            let sig_alg = tlv(0x30, &tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]));
            let sig_oct = tlv(0x04, &[0xde, 0xad, 0xbe, 0xef]);
            let mut si_body = Vec::new();
            si_body.extend_from_slice(&ver);
            si_body.extend_from_slice(&sid);
            si_body.extend_from_slice(&sha256_alg);
            si_body.extend_from_slice(&sig_alg);
            si_body.extend_from_slice(&sig_oct);
            let si_set = tlv(0x31, &tlv(0x30, &si_body));

            let mut sd_body = Vec::new();
            sd_body.extend_from_slice(&ver);
            sd_body.extend_from_slice(&tlv(0x31, &sha256_alg));
            sd_body.extend_from_slice(&tlv(0x30, &tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01])));
            sd_body.extend_from_slice(&si_set);
            let sd = tlv(0x30, &sd_body);

            let mut ci_body = tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
            ci_body.extend_from_slice(&tlv(0xa0, &sd));
            let pkcs7 = tlv(0x30, &ci_body);

            let mut signed = ko.clone();
            signed.extend_from_slice(&pkcs7);
            signed.extend_from_slice(&[1, 4, 2, 0, 0, 0, 0, 0]);
            signed.extend_from_slice(&(pkcs7.len() as u32).to_be_bytes());
            signed.extend_from_slice(b"~Module signature appended~\n");
            signed
        };

        // IssuerAndSerialNumber (0x30)
        let cn_atv = tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"Kernel Build Key")].concat(),
        );
        let issuer = tlv(0x30, &tlv(0x31, &cn_atv));
        let mut sid1_body = issuer;
        sid1_body.extend_from_slice(&tlv(0x02, &[0x00, 0x12, 0xab]));
        add_mock_file(&mut sys, "/tmp/pkcs7-ias.ko", make_pkcs7_ko(tlv(0x30, &sid1_body)));

        sys.stdout.clear();
        assert_eq!(run(b"modinfo", &[b"-F", b"signer", b"/tmp/pkcs7-ias.ko"], &mut sys), 0);
        assert_eq!(sys.stdout, b"Kernel Build Key\n");
        sys.stdout.clear();
        assert_eq!(run(b"modinfo", &[b"-F", b"sig_key", b"/tmp/pkcs7-ias.ko"], &mut sys), 0);
        assert_eq!(sys.stdout, b"12:AB\n");
        sys.stdout.clear();
        assert_eq!(run(b"modinfo", &[b"-F", b"sig_hashalgo", b"/tmp/pkcs7-ias.ko"], &mut sys), 0);
        assert_eq!(sys.stdout, b"sha256\n");

        // SubjectKeyIdentifier (0x80)
        add_mock_file(
            &mut sys,
            "/tmp/pkcs7-ski.ko",
            make_pkcs7_ko(tlv(0x80, &[0xaa, 0xbb, 0xcc, 0xdd])),
        );
        sys.stdout.clear();
        assert_eq!(run(b"modinfo", &[b"-F", b"sig_key", b"/tmp/pkcs7-ski.ko"], &mut sys), 0);
        assert_eq!(sys.stdout, b"AA:BB:CC:DD\n");

        // depmod -o DIR without trailing slash
        sys.dirs.push(b"/lib/modules/6.11.0".to_vec());
        sys.stats.insert(b"/lib/modules/6.11.0".to_vec(), dir_stat());
        sys.dirs.push(b"/lib/modules/6.11.0/kernel".to_vec());
        sys.stats.insert(b"/lib/modules/6.11.0/kernel".to_vec(), dir_stat());
        add_mock_file(&mut sys, "/lib/modules/6.11.0/kernel/exp.ko", ko.clone());
        assert_eq!(run(b"depmod", &[b"-o", b"/out2"], &mut sys), 0);
        assert!(sys.files.contains_key(b"/out2/lib/modules/6.11.0/modules.dep".as_slice()));

        // insmod + rmmod + live modprobe kernel paths
        add_mock_file(&mut sys, "/tmp/live-mod.ko", ko.clone());
        assert_eq!(
            run(b"insmod", &[b"/tmp/live-mod.ko", b"foo=1"], &mut sys),
            0
        );
        assert_eq!(sys.loaded_modules.len(), 1);
        assert_eq!(sys.loaded_modules[0].1, b"foo=1");

        assert_eq!(run(b"rmmod", &[b"live-mod"], &mut sys), 0);
        assert_eq!(
            sys.removed_modules,
            vec![(b"live_mod".to_vec(), 0x800)]
        );

        add_mock_file(
            &mut sys,
            "/lib/modules/6.11.0/modules.dep",
            b"kernel/exp.ko:\n".to_vec(),
        );
        assert_eq!(run(b"modprobe", &[b"exp"], &mut sys), 0);
        assert_eq!(sys.loaded_modules.len(), 2);
        assert_eq!(run(b"modprobe", &[b"-r", b"exp"], &mut sys), 0);
        assert_eq!(sys.removed_modules.len(), 2);
    }
}
