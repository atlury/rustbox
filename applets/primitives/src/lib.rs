// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{string::String, vec::Vec};
use rustbox_sys::{stream, write_fd};

macro_rules! push_bytes {
    ($buf:expr, $($part:expr),+ $(,)?) => {{
        use $crate::common::PushBytesExt as _;
        $( ($buf).push_piece($part); )+
    }};
}

macro_rules! parse_cli_or_ret {
    ($prog:expr, $args:expr, $specs:expr, $mode:expr, $locale:expr, $err:expr, $sys:expr) => {
        match $crate::common::parse_cli($prog, $args, $specs, $mode, $locale, $err, $sys) {
            Ok(p) => p,
            Err(rc) => return rc,
        }
    };
}

mod process_more;
mod storage_more;
mod console_more;
mod clocks;
mod cat;
mod pager;
mod comm;
mod common;
mod cut;
mod csplit;
mod ends;
mod fmt;
mod helpers;
mod ldconfig;
mod factor;
mod join;
mod login;
#[path = "../ports/m4.rs"]
mod m4;
pub use m4::m4;
mod sessions;
mod hostid;
mod lookup;
mod fetch;
mod ip;
mod peer;
mod ssh;
mod od;
mod paste;
mod pr;
mod ptx;
mod ports;
mod records;
mod resolve;
mod sort;
mod shuf;
mod stat;
mod mounts;
mod swap;
mod volume;
mod lsblk;
mod system;
mod reports;
mod processes;
mod scheduler;
mod blkid;
mod partitions;
mod sum;
mod tr;
mod tsort;
mod uniq;
mod wc;

fn command<'a>(argv: &'a [&'a [u8]], family: &[u8]) -> Result<(&'a [u8], &'a [&'a [u8]]), String> {
    let (invocation, args) = argv.split_first().ok_or("missing command")?;
    let name = invocation.rsplit(|&b| b == b'/').next().unwrap_or_default();
    let (name, args) = if name == family {
        let (&name, args) = args.split_first().ok_or("missing applet name")?;
        (name, args)
    } else {
        (name, args)
    };
    let name = if name == b"ginstall" && family == b"rustbox-fs" { b"install" } else { name };
    Ok((name, args))
}

// GNU short bundles and unambiguous long names. Keep arguments in encounter order for last-option-wins behavior.
type OptionSpec = (u8, &'static [u8]);
struct Options<'a> {
    flags: Vec<u8>,
    values: Vec<(u8, &'a [u8])>,
    operands: Vec<&'a [u8]>,
}
fn options<'a>(
    args: &[&'a [u8]],
    specs: &[OptionSpec],
    stop_at_operand: bool,
    takes_value: &[u8],
) -> Result<Options<'a>, String> {
    parse_options(args, specs, stop_at_operand, takes_value, &[], &[])
}
fn parse_options<'a>(
    args: &[&'a [u8]],
    specs: &[OptionSpec],
    stop_at_operand: bool,
    takes_value: &[u8],
    defaults: &[OptionSpec],
    optional_short: &[u8],
) -> Result<Options<'a>, String> {
    let mut parsed = Options { flags: Vec::new(), values: Vec::new(), operands: Vec::new() };
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        if arg == b"--" {
            parsed.operands.extend(args);
            break;
        }
        if arg == b"-" || !arg.starts_with(b"-") {
            parsed.operands.push(arg);
            if stop_at_operand {
                parsed.operands.extend(args);
                break;
            }
        } else if let Some(long) = arg.strip_prefix(b"--") {
            let mut split = long.splitn(2, |&b| b == b'=');
            let name = split.next().unwrap_or_default();
            let value = split.next();
            let standard: &[OptionSpec] = &[(b'?', b"help"), (254, b"version")];
            let mut matches = specs
                .iter()
                .chain(standard)
                .filter(|(_, full)| !full.is_empty() && !name.is_empty() && full.starts_with(name));
            let key = if let Some(&(key, _)) = matches.clone().find(|(_, full)| *full == name) {
                key
            } else {
                let &(key, _) = matches.next().ok_or("unknown long option")?;
                if matches.next().is_some() {
                    return Err("ambiguous long option".into());
                }
                key
            };
            if takes_value.contains(&key) {
                parsed.values.push((
                    key,
                    value
                        .or_else(|| args.next())
                        .ok_or("missing option argument")?,
                ));
            } else if let Some(default) = option_default(defaults, key) {
                parsed.values.push((key, value.unwrap_or(default)));
            } else if optional_short.contains(&key) {
                if let Some(value) = value {
                    parsed.values.push((key, value));
                }
            } else if value.is_some() {
                return Err("unexpected option argument".into());
            }
            parsed.flags.push(key);
            if key == b'?' || key == 254 {
                break;
            }
        } else {
            for (i, &key) in arg[1..].iter().enumerate() {
                if !key.is_ascii() || !specs.iter().any(|&(short, _)| short == key) {
                    return Err("unknown short option".into());
                }
                parsed.flags.push(key);
                if optional_short.contains(&key) {
                    parsed.values.push((key, &arg[i + 2..]));
                    break;
                }
                if takes_value.contains(&key) {
                    parsed.values.push((
                        key,
                        if i + 2 < arg.len() {
                            &arg[i + 2..]
                        } else {
                            args.next().ok_or("missing option argument")?
                        },
                    ));
                    break;
                }
                if let Some(default) = option_default(defaults, key) {
                    parsed.values.push((key, default));
                }
            }
        }
    }
    Ok(parsed)
}
impl Options<'_> {
    fn info(&self, usage: &[u8]) -> Result<bool, String> {
        let bytes: &[u8] = match self.flags.last() {
            Some(b'?') => usage,
            Some(254) => rustbox_sys::VERSION,
            _ => return Ok(false),
        };
        stream::confine(&[])?;
        write_fd(1, bytes)?;
        Ok(true)
    }
}

fn filter_input(file: &stream::Operand) -> Result<stream::Reader, String> {
    let reader = file.open()?;
    if reader.same_regular_stdout()? {
        return Err("input file is output file".into());
    }
    Ok(reader)
}
pub fn fs_startup(argv: &[&[u8]]) -> rustbox_sys::Startup {
    match command(argv, b"rustbox-fs") {
        Ok((b"dmesg", args)) if !args.iter().any(|s|s.starts_with(b"-F")||s.starts_with(b"--file"))=>rustbox_sys::Startup::KernelLog,
        Ok((b"fsfreeze" | b"fstrim" | b"losetup" | b"swapon" | b"swapoff", args)) if !args.is_empty() => rustbox_sys::Startup::Mount,
        Ok((b"mount" | b"umount", args)) if !args.is_empty() => rustbox_sys::Startup::Mount,
        Ok((b"chown" | b"chgrp" | b"install", _)) => rustbox_sys::Startup::Ownership,
        Ok((b"cp" | b"mv", _)) => rustbox_sys::Startup::Transfer,
        Ok((b"mknod", _)) => rustbox_sys::Startup::DeviceNode,
        _ => rustbox_sys::Startup::Ordinary,
    }
}

pub fn env_startup(argv: &[&[u8]]) -> rustbox_sys::Startup {
    match command(argv, b"rustbox-env") {
        Ok((b"hostname", [name] | [name, b"--"])) if *name == b"-" || !name.starts_with(b"-") => rustbox_sys::Startup::Hostname,
        Ok((b"hostname", [b"--", _])) => rustbox_sys::Startup::Hostname,
        Ok((b"kill" | b"pkill", _)) => rustbox_sys::Startup::Signal,
        Ok((b"nft",_)) => rustbox_sys::Startup::Network,
        Ok((b"ip",args)) if args.iter().any(|a|matches!(*a,b"set"|b"add"|b"del")) => rustbox_sys::Startup::Network,
        Ok((b"chroot", _)) => rustbox_sys::Startup::ChangeRoot,
        Ok((b"find", args)) if args.iter().any(|a| matches!(*a,b"-exec"|b"-execdir"|b"-ok"|b"-okdir"))=>rustbox_sys::Startup::Execute,
        Ok((b"watch" | b"unshare" | b"nsenter" | b"taskset" | b"chrt" | b"ionice" | b"prlimit" | b"flock" | b"xargs" | b"env" | b"nohup" | b"timeout", _)) => rustbox_sys::Startup::Execute,
        Ok((b"nice", args)) if !args.is_empty() => rustbox_sys::Startup::Niceness,
        _ => rustbox_sys::Startup::Ordinary,
    }
}

type AppletFn = fn(&[u8], &[&[u8]]) -> Result<(), String>;

#[inline(never)]
fn dispatch_table(
    table: &[(&[u8], AppletFn)],
    name: &[u8],
    args: &[&[u8]],
) -> Option<Result<(), String>> {
    let idx = table.binary_search_by_key(&name, |&(k, _)| k).ok()?;
    Some((table[idx].1)(name, args))
}

fn run_path_part(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let zero: OptionSpec = (b'z', b"zero");
    let (specs, usage): (&[OptionSpec], &[u8]) = match name {
        b"dirname" => (&[zero], b"dirname [-z] NAME...\n"),
        _ => (
            &[(b'a', b"multiple"), (b's', b"suffix"), zero],
            b"basename [-z] NAME [SUFFIX]\nbasename [-az] [-s SUFFIX] NAME...\n",
        ),
    };
    let basename = name == b"basename";
    let mut opt = options(args, specs, basename, b"s")?;
    if opt.info(usage)? {
        return Ok(());
    }
    stream::confine(&[])?;
    if opt.operands.is_empty() {
        return Err("missing path operand".into());
    }
    let mut suffix = opt.values.last().map(|(_, v)| *v);
    if basename && suffix.is_none() && !opt.flags.contains(&b'a') {
        match opt.operands.len() {
            1 => {}
            2 => suffix = opt.operands.pop(),
            _ => return Err("extra basename operand".into()),
        }
    }
    let end = if opt.flags.contains(&b'z') { 0 } else { b'\n' };
    let mut out = Vec::new();
    for operand in opt.operands {
        let value = if basename {
            rustbox_core::path::basename_with_suffix(operand, suffix)
        } else {
            rustbox_core::path::dirname_bytes(operand)
        };
        out.extend_from_slice(value);
        out.push(end);
    }
    write_fd(1, &out)
}

fn run_getconf(_: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let opts = options(args, &[], false, &[])?;
    if opts.info(b"Usage: getconf VARIABLE [PATH]\n")? {
        return Ok(());
    }
    let value = rustbox_sys::primitives::configuration(&opts.operands)?;
    stream::confine(&[])?;
    write_fd(1, value.as_bytes())?;
    write_fd(1, b"\n")
}

fn run_hostname(_: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let parsed = options(args, &[], false, &[])?;
    if parsed.info(b"hostname [NAME]\nPrint or set the Linux hostname.\n")? {
        return Ok(());
    }
    use rustbox_sys::primitives::{Access, Sys};
    match parsed.operands.as_slice() {
        [] => {
            let mut name = Sys::confine(Access::Uname)?
                .uname()
                .map_err(|e| alloc::format!("hostname: uname: Linux errno {e}"))?
                .nodename;
            name.push(b'\n');
            write_fd(1, &name)
        }
        [name] => Sys::confine(Access::SetHostname)?
            .set_hostname(name)
            .map_err(|e| alloc::format!("hostname: sethostname: Linux errno {e}")),
        _ => Err("hostname: extra operand".into()),
    }
}

macro_rules! wrap_args {
    ($id:ident, $call:path) => {
        fn $id(_: &[u8], args: &[&[u8]]) -> Result<(), String> {
            $call(args)
        }
    };
}

wrap_args!(fs_dmesg, reports::dmesg);
wrap_args!(fs_lspci, reports::pci);
wrap_args!(fs_free, system::free);
wrap_args!(fs_vmstat, system::vmstat);
wrap_args!(fs_sysctl, system::sysctl);
wrap_args!(fs_lsmem, system::lsmem);
wrap_args!(fs_lscpu, system::lscpu);
wrap_args!(fs_lsblk, lsblk::run);
wrap_args!(fs_mountpoint, mounts::point);
wrap_args!(fs_findmnt, mounts::findmnt::find);
wrap_args!(fs_mount, mounts::mount);
wrap_args!(fs_umount, mounts::unmount);
wrap_args!(fs_stat, stat::run);

wrap_args!(tx_cat, cat::run);
wrap_args!(tx_comm, comm::run);
wrap_args!(tx_csplit, csplit::run);
wrap_args!(tx_cut, cut::run);
wrap_args!(tx_factor, factor::run);
wrap_args!(tx_fmt, fmt::run);
wrap_args!(tx_join, join::run);
wrap_args!(tx_od, od::run);
wrap_args!(tx_paste, paste::run);
wrap_args!(tx_pr, pr::run);
wrap_args!(tx_ptx, ptx::run);
wrap_args!(tx_shuf, shuf::run);
wrap_args!(tx_sort, sort::run);
wrap_args!(tx_tr, tr::run);
wrap_args!(tx_tsort, tsort::run);
wrap_args!(tx_uniq, uniq::run);
wrap_args!(tx_wc, wc::run);

wrap_args!(ev_blkid, blkid::run);
wrap_args!(ev_flock, helpers::flock);
wrap_args!(ev_hostid, hostid::run);
wrap_args!(ev_ip, ip::run);
wrap_args!(ev_ldconfig, ldconfig::run);
wrap_args!(ev_ldd, helpers::ldd);
wrap_args!(ev_logname, login::logname);
wrap_args!(ev_lsof, processes::descriptors);
wrap_args!(ev_nft, ip::nft);
wrap_args!(ev_pinky, sessions::pinky);
wrap_args!(ev_ss, ip::sockets);
wrap_args!(ev_ssh, ssh::connect);
wrap_args!(ev_ssh_keygen, ssh::keygen);
wrap_args!(ev_uptime, login::uptime);
wrap_args!(ev_users, login::users);
wrap_args!(ev_watch, helpers::watch);
wrap_args!(ev_which, helpers::which);
wrap_args!(ev_who, sessions::who);
wrap_args!(ev_wipefs, blkid::wipe);
wrap_args!(pr_pidof, processes::pidof);

const FS_TABLE: &[(&[u8], AppletFn)] = &[
    (b"attr", ports::filesystem),
    (b"basename", run_path_part),
    (b"chacl", ports::filesystem),
    (b"chgrp", ports::filesystem),
    (b"chmod", ports::filesystem),
    (b"chown", ports::filesystem),
    (b"cp", ports::filesystem),
    (b"df", ports::filesystem),
    (b"dir", ports::filesystem),
    (b"dircolors", ports::filesystem),
    (b"dirname", run_path_part),
    (b"dmesg", fs_dmesg),
    (b"du", ports::filesystem),
    (b"findmnt", fs_findmnt),
    (b"free", fs_free),
    (b"fsfreeze", volume::run),
    (b"fstrim", volume::run),
    (b"getfacl", ports::filesystem),
    (b"getfattr", ports::filesystem),
    (b"ginstall", ports::filesystem),
    (b"install", ports::filesystem),
    (b"link", ports::filesystem),
    (b"ln", ports::filesystem),
    (b"losetup", volume::run),
    (b"ls", ports::filesystem),
    (b"lsblk", fs_lsblk),
    (b"lscpu", fs_lscpu),
    (b"lsmem", fs_lsmem),
    (b"lspci", fs_lspci),
    (b"mkdir", ports::filesystem),
    (b"mkfifo", ports::filesystem),
    (b"mknod", ports::filesystem),
    (b"mkswap", swap::run),
    (b"mktemp", ports::filesystem),
    (b"mount", fs_mount),
    (b"mountpoint", fs_mountpoint),
    (b"mv", ports::filesystem),
    (b"pathchk", ports::filesystem),
    (b"pwd", ports::filesystem),
    (b"readlink", resolve::run),
    (b"realpath", resolve::run),
    (b"rm", ports::filesystem),
    (b"rmdir", ports::filesystem),
    (b"setfacl", ports::filesystem),
    (b"setfattr", ports::filesystem),
    (b"shred", ports::filesystem),
    (b"stat", fs_stat),
    (b"swapoff", swap::run),
    (b"swapon", swap::run),
    (b"sync", ports::filesystem),
    (b"sysctl", fs_sysctl),
    (b"touch", ports::filesystem),
    (b"truncate", ports::filesystem),
    (b"umount", fs_umount),
    (b"unlink", ports::filesystem),
    (b"vdir", ports::filesystem),
    (b"vmstat", fs_vmstat),
];

const TEXT_TABLE: &[(&[u8], AppletFn)] = &[
    (b"cat", tx_cat),
    (b"comm", tx_comm),
    (b"csplit", tx_csplit),
    (b"cut", tx_cut),
    (b"dd", ports::run),
    (b"echo", ports::run),
    (b"expand", ports::run),
    (b"factor", tx_factor),
    (b"fmt", tx_fmt),
    (b"fold", ports::run),
    (b"head", ends::run),
    (b"join", tx_join),
    (b"less", pager::run),
    (b"more", pager::run),
    (b"nl", ports::run),
    (b"numfmt", ports::run),
    (b"od", tx_od),
    (b"paste", tx_paste),
    (b"pr", tx_pr),
    (b"printf", ports::run),
    (b"ptx", tx_ptx),
    (b"seq", ports::run),
    (b"shuf", tx_shuf),
    (b"sort", tx_sort),
    (b"split", ports::run),
    (b"tac", ports::run),
    (b"tail", ends::run),
    (b"tee", ports::run),
    (b"tr", tx_tr),
    (b"tsort", tx_tsort),
    (b"unexpand", ports::run),
    (b"uniq", tx_uniq),
    (b"wc", tx_wc),
    (b"yes", ports::run),
];

const ENV_TABLE: &[(&[u8], AppletFn)] = &[
    (b"blkid", ev_blkid),
    (b"chrt", scheduler::run),
    (b"curl", fetch::run),
    (b"dig", lookup::run),
    (b"fdisk", partitions::run),
    (b"flock", ev_flock),
    (b"getconf", run_getconf),
    (b"host", lookup::run),
    (b"hostid", ev_hostid),
    (b"hostname", run_hostname),
    (b"ionice", scheduler::run),
    (b"ip", ev_ip),
    (b"ldconfig", ev_ldconfig),
    (b"ldd", ev_ldd),
    (b"logname", ev_logname),
    (b"lsof", ev_lsof),
    (b"nc", peer::run),
    (b"nft", ev_nft),
    (b"nsenter", scheduler::run),
    (b"nslookup", lookup::run),
    (b"pgrep", processes::run),
    (b"ping", peer::run),
    (b"pinky", ev_pinky),
    (b"pkill", processes::run),
    (b"prlimit", scheduler::run),
    (b"ps", processes::run),
    (b"pstree", processes::run),
    (b"sfdisk", partitions::run),
    (b"ss", ev_ss),
    (b"ssh", ev_ssh),
    (b"ssh-keygen", ev_ssh_keygen),
    (b"taskset", scheduler::run),
    (b"unshare", scheduler::run),
    (b"uptime", ev_uptime),
    (b"users", ev_users),
    (b"watch", ev_watch),
    (b"wget", fetch::run),
    (b"which", ev_which),
    (b"who", ev_who),
    (b"wipefs", ev_wipefs),
];

const EXTRA_PRIMITIVES_TABLE: &[(&[u8], AppletFn)] = &[
    (b"blkdiscard", storage_more::run),
    (b"blockdev", storage_more::run),
    (b"bridge", ip::links),
    (b"cal", console_more::run),
    (b"capsh", process_more::run),
    (b"clear", console_more::run),
    (b"column", console_more::run),
    (b"dmidecode", process_more::run),
    (b"dumpe2fs", storage_more::run),
    (b"e2label", storage_more::run),
    (b"efibootmgr", process_more::run),
    (b"efivar", process_more::run),
    (b"ethtool", ip::links),
    (b"fallocate", storage_more::run),
    (b"findfs", storage_more::run),
    (b"fuser", process_more::run),
    (b"getcap", process_more::run),
    (b"gpgv", console_more::run),
    (b"hexdump", console_more::run),
    (b"hwclock", clocks::run),
    (b"iostat", process_more::run),
    (b"keyctl", process_more::run),
    (b"lsns", process_more::run),
    (b"lsusb", storage_more::run),
    (b"man", console_more::run),
    (b"mcookie", process_more::run),
    (b"mdev", storage_more::run),
    (b"ncal", console_more::run),
    (b"nroff", console_more::run),
    (b"ntpdig", clocks::run),
    (b"partx", storage_more::run),
    (b"pidof", pr_pidof),
    (b"pivot_root", mounts::handoff),
    (b"pmap", process_more::run),
    (b"renice", process_more::run),
    (b"reset", console_more::run),
    (b"rev", console_more::run),
    (b"rfkill", process_more::run),
    (b"rsync", process_more::run),
    (b"run-parts", process_more::run),
    (b"script", console_more::run),
    (b"setcap", process_more::run),
    (b"setpriv", process_more::run),
    (b"setsid", process_more::run),
    (b"switch_root", mounts::handoff),
    (b"tc", ip::links),
    (b"time", process_more::run),
    (b"top", process_more::run),
    (b"utmpdump", console_more::run),
    (b"uuidgen", console_more::run),
    (b"uuidparse", console_more::run),
    (b"vi", console_more::run),
    (b"wdctl", process_more::run),
    (b"xxd", console_more::run),
    (b"zramctl", storage_more::run),
];

pub fn fs(argv: &[&[u8]]) -> Result<(), String> {
    let (name, args) = command(argv, b"rustbox-fs")?;
    dispatch_table(FS_TABLE, name, args).unwrap_or_else(|| Err("rustbox-fs: unknown applet".into()))
}

pub fn text(argv: &[&[u8]]) -> Result<(), String> {
    let (name, args) = command(argv, b"rustbox-text")?;
    dispatch_table(TEXT_TABLE, name, args)
        .unwrap_or_else(|| Err("rustbox-text: unknown applet".into()))
}

pub fn env(argv: &[&[u8]]) -> Result<(), String> {
    let (name, args) = command(argv, b"rustbox-env")?;
    if let Some(res) = dispatch_table(ENV_TABLE, name, args) {
        return res;
    }
    ports::environment(name, args)
}

pub fn hash(argv: &[&[u8]]) -> Result<(), String> {
    let (n, a) = command(argv, b"rustbox-hash")?;
    if n == b"sum" {
        return sum::run(a);
    }
    ports::hash(n, a)
}

pub fn encode(argv: &[&[u8]]) -> Result<(), String> {
    let (n, a) = command(argv, b"rustbox-encode")?;
    ports::encode(n, a)
}

fn is_fs_applet(name: &[u8]) -> bool {
    FS_TABLE.binary_search_by_key(&name, |&(k, _)| k).is_ok()
}

fn is_text_applet(name: &[u8]) -> bool {
    TEXT_TABLE.binary_search_by_key(&name, |&(k, _)| k).is_ok()
}

fn is_hash_applet(name: &[u8]) -> bool {
    matches!(
        name,
        b"sum"
            | b"cksum"
            | b"b2sum"
            | b"md5sum"
            | b"sha1sum"
            | b"sha224sum"
            | b"sha256sum"
            | b"sha384sum"
            | b"sha512sum"
    )
}

fn is_encode_applet(name: &[u8]) -> bool {
    matches!(name, b"basenc" | b"base32" | b"base64")
}

pub fn primitives_startup(argv: &[&[u8]]) -> rustbox_sys::Startup {
    let Some((&first, rest)) = argv.split_first() else {
        return rustbox_sys::Startup::Ordinary;
    };
    let name = first.rsplit(|&b| b == b'/').next().unwrap_or_default();
    match name {
        b"rustbox-primitives" => {
            if rest.is_empty() {
                rustbox_sys::Startup::Ordinary
            } else {
                primitives_startup(rest)
            }
        }
        b"hwclock" | b"ntpdig" if rest.iter().any(|s|matches!(*s,b"-S"|b"--step"|b"--hctosys"|b"--systohc") || (name==b"hwclock" && s.starts_with(b"-") && (s.contains(&b's') || s.contains(&b'w')))) => rustbox_sys::Startup::Clock,
        b"renice" => rustbox_sys::Startup::Priority,
        b"run-parts" => rustbox_sys::Startup::Execute,
        b"mdev" => rustbox_sys::Startup::DeviceNode,
        b"setcap" => rustbox_sys::Startup::FileCaps,
        b"pivot_root" | b"blkdiscard" => rustbox_sys::Startup::Mount,
        b"switch_root" => rustbox_sys::Startup::BootRoot,
        b"setsid" | b"setpriv" | b"time" | b"script" | b"capsh" => rustbox_sys::Startup::Execute,
        b"rustbox-fs" => fs_startup(argv),
        b"rustbox-env" => env_startup(argv),
        b"rustbox-text" | b"rustbox-hash" | b"rustbox-encode" => rustbox_sys::Startup::Ordinary,
        _ if is_fs_applet(name) => fs_startup(argv),
        _ if is_text_applet(name) || is_hash_applet(name) || is_encode_applet(name) => {
            rustbox_sys::Startup::Ordinary
        }
        _ => env_startup(argv),
    }
}

pub fn primitives(argv: &[&[u8]]) -> Result<(), String> {
    let (&first, rest) = argv.split_first().ok_or("missing command")?;
    let name = first.rsplit(|&b| b == b'/').next().unwrap_or_default();
    if name == b"rustbox-primitives" {
        return if rest.is_empty() {
            Err("missing applet name".into())
        } else {
            primitives(rest)
        };
    }
    if matches!(rest, [b"--version"]) && matches!(name, b"findfs" | b"blockdev" | b"pivot_root" | b"switch_root") {
        return rustbox_sys::write_fd(1, rustbox_sys::VERSION);
    }
    if let Some(res) = dispatch_table(EXTRA_PRIMITIVES_TABLE, name, rest) {
        return res;
    }
    match name {
        b"rustbox-fs" => fs(argv),
        b"rustbox-text" => text(argv),
        b"rustbox-env" => env(argv),
        b"rustbox-hash" => hash(argv),
        b"rustbox-encode" => encode(argv),
        _ if is_fs_applet(name) => fs(argv),
        _ if is_text_applet(name) => text(argv),
        _ if is_hash_applet(name) => hash(argv),
        _ if is_encode_applet(name) => encode(argv),
        _ => env(argv),
    }
}

// A bare method is a choice in its own right, even after an explicit value.
fn option_default(defaults: &[OptionSpec], key: u8) -> Option<&'static [u8]> {
    for &(flag, value) in defaults {
        if flag == key {
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod r4_dispatch_tests {
    use super::{ENV_TABLE, EXTRA_PRIMITIVES_TABLE, FS_TABLE, TEXT_TABLE, ports};

    #[test]
    fn all_applet_dispatch_tables_are_strictly_sorted() {
        for tbl in [FS_TABLE, TEXT_TABLE, ENV_TABLE, EXTRA_PRIMITIVES_TABLE] {
            for w in tbl.windows(2) {
                assert!(
                    w[0].0 < w[1].0,
                    "unsorted dispatch entries: {:?} >= {:?}",
                    core::str::from_utf8(w[0].0),
                    core::str::from_utf8(w[1].0)
                );
            }
        }
        ports::assert_port_tables_sorted();
    }
}
