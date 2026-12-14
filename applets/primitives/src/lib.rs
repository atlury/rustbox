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
    if name == b"ginstall" && family == b"rustbox-fs" {
        Ok((b"install", args))
    } else if name == family {
        let (name, args) = args.split_first().ok_or("missing applet name")?;
        Ok((name, args))
    } else {
        Ok((name, args))
    }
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
    optional_value: &[u8],
    optional_short: &[u8],
) -> Result<Options<'a>, String> {
    let mut parsed = Options {
        flags: Vec::new(),
        values: Vec::new(),
        operands: Vec::new(),
    };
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
            } else if optional_value.contains(&key) {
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
            }
        }
    }
    Ok(parsed)
}

impl Options<'_> {
    fn info(&self, usage: &[u8]) -> Result<bool, String> {
        let bytes: &[u8] = match self.flags.last() {
            Some(b'?') => usage,
            Some(254) => concat!("Rustbox ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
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
        Ok((b"mknod", _)) => rustbox_sys::Startup::DeviceNode,
        _ => rustbox_sys::Startup::Ordinary,
    }
}

pub fn env_startup(argv: &[&[u8]]) -> rustbox_sys::Startup {
    match command(argv, b"rustbox-env") {
        Ok((b"hostname", [name])) if *name == b"-" || !name.starts_with(b"-") => rustbox_sys::Startup::Hostname,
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

pub fn fs(argv: &[&[u8]]) -> Result<(), String> {
    let (name, args) = command(argv, b"rustbox-fs")?;
    match name {
        b"dmesg" => return reports::dmesg(args),
        b"lspci" => return reports::pci(args),
        b"free" => return system::free(args),
        b"vmstat" => return system::vmstat(args),
        b"sysctl" => return system::sysctl(args),
        b"lsmem" => return system::lsmem(args),
        b"lscpu" => return system::lscpu(args),
        b"lsblk" => return lsblk::run(args),
        b"mountpoint" => return mounts::point(args),
        b"findmnt" => return mounts::find(args),
        b"mount" => return mounts::mount(args),
        b"fsfreeze" | b"fstrim" | b"losetup" => return volume::run(name,args),
        b"mkswap" | b"swapon" | b"swapoff" => return swap::run(name,args),
        b"umount" => return mounts::unmount(args),
        _ => (),
    }
    if matches!(
        name,
        b"ln"
            | b"cp"
            | b"mv"
            | b"install"
            | b"df" | b"du" | b"sync"
            | b"dircolors" | b"mkfifo" | b"mknod" | b"shred"
            | b"link"
            | b"unlink"
            | b"pwd"
            | b"pathchk"
            | b"truncate"
            | b"ls"
            | b"dir"
            | b"vdir"
            | b"rm"
            | b"touch"
            | b"chmod"
            | b"chown"
            | b"chgrp"
            | b"getfacl"
            | b"setfacl"
            | b"chacl"
            | b"getfattr"
            | b"setfattr"
            | b"attr"
            | b"mkdir"
            | b"rmdir"
            | b"mktemp"
    ) {
        return ports::filesystem(name, args);
    }
    if name == b"stat" {
        return stat::run(args);
    }
    if matches!(name, b"realpath" | b"readlink") {
        return resolve::run(name, args);
    }
    let zero: OptionSpec = (b'z', b"zero");
    let (specs, usage): (&[OptionSpec], &[u8]) = match name {
        b"dirname" => (&[zero], b"dirname [-z] NAME...\n"),
        b"basename" => (
            &[(b'a', b"multiple"), (b's', b"suffix"), zero],
            b"basename [-z] NAME [SUFFIX]\nbasename [-az] [-s SUFFIX] NAME...\n",
        ),
        _ => return Err("rustbox-fs: unknown applet".into()),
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

pub fn text(argv: &[&[u8]]) -> Result<(), String> {
    match command(argv, b"rustbox-text")? {
        (
            name @ (b"tac" | b"nl" | b"numfmt" | b"split" | b"seq" | b"fold" | b"expand"
            | b"unexpand" | b"echo" | b"yes" | b"printf" | b"tee" | b"dd"),
            args,
        ) => ports::run(name, args),
        (b"csplit", args) => csplit::run(args),
        (b"pr", args) => pr::run(args),
        (b"ptx", args) => ptx::run(args),
        (b"factor", args) => factor::run(args),
        (b"shuf", args) => shuf::run(args),
        (b"fmt", args) => fmt::run(args),
        (name @ (b"less" | b"more"), args) => pager::run(name,args),
        (b"cat", args) => cat::run(args),
        (b"uniq", args) => uniq::run(args),
        (b"comm", args) => comm::run(args),
        (b"cut", args) => cut::run(args),
        (b"paste", args) => paste::run(args),
        (b"tsort", args) => tsort::run(args),
        (b"wc", args) => wc::run(args),
        (b"od", args) => od::run(args),
        (b"join", args) => join::run(args),
        (b"tr", args) => tr::run(args),
        (b"sort", args) => sort::run(args),
        (name @ (b"head" | b"tail"), args) => ends::run(name, args),
        _ => Err("rustbox-text: unknown applet".into()),
    }
}

pub fn env(argv: &[&[u8]]) -> Result<(), String> {
    let (name, args) = command(argv, b"rustbox-env")?;
    if matches!(name,b"fdisk"|b"sfdisk") { return partitions::run(name,args); }
    if matches!(name,b"unshare"|b"nsenter"|b"taskset"|b"chrt"|b"ionice"|b"prlimit") { return scheduler::run(name,args); }
    if matches!(name,b"ps"|b"pgrep"|b"pkill"|b"pstree") { return processes::run(name,args); }
    if name == b"wipefs" { return blkid::wipe(args); }
    if name == b"blkid" { return blkid::run(args); }
    if name == b"ldconfig" { return ldconfig::run(args); }
    if name == b"ldd" { return helpers::ldd(args); }
    if name == b"which" { return helpers::which(args); }
    if name == b"lsof" { return processes::descriptors(args); }
    if name == b"watch" { return helpers::watch(args); }
    if name == b"flock" { return helpers::flock(args); }
    if name == b"who" {return sessions::who(args);}
    if name == b"pinky" {return sessions::pinky(args);}
    if name == b"uptime" { return login::uptime(args); }
    if name==b"ss" {return ip::sockets(args);}
    if name==b"ssh" {return ssh::connect(args);}
    if name==b"ssh-keygen" {return ssh::keygen(args);}
    if name==b"nft" {return ip::nft(args);}
    if matches!(name,b"nc"|b"ping") {return peer::run(name,args);}
    if name==b"ip" {return ip::run(args);}
    if matches!(name,b"curl"|b"wget") { return fetch::run(name,args); }
    if matches!(name,b"dig"|b"host"|b"nslookup") { return lookup::run(name,args); }
    if name == b"hostid" { return hostid::run(args); }
    if name == b"logname" { return login::logname(args); }
    if name == b"users" { return login::users(args); }
    if name == b"hostname" {
        let parsed = options(args, &[], false, &[])?;
        if parsed.info(b"hostname [NAME]\nPrint or set the Linux hostname.\n")? {
            return Ok(());
        }
        use rustbox_sys::primitives::{Access, Sys};
        return match parsed.operands.as_slice() {
            [] => {
                let mut name = Sys::confine(Access::Uname)?.uname().map_err(|e| alloc::format!("hostname: uname: Linux errno {e}"))?.nodename;
                name.push(b'\n');
                write_fd(1, &name)
            }
            [name] => Sys::confine(Access::SetHostname)?.set_hostname(name).map_err(|e| alloc::format!("hostname: sethostname: Linux errno {e}")),
            _ => Err("hostname: extra operand".into()),
        };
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
    matches!(
        name,
        b"mount"
            | b"umount"
            | b"fsfreeze"
            | b"fstrim"
            | b"losetup"
            | b"mkswap"
            | b"swapon"
            | b"swapoff"
            | b"findmnt"
            | b"mountpoint"
            | b"lsblk"
            | b"lspci"
            | b"dmesg"
            | b"free"
            | b"vmstat"
            | b"sysctl"
            | b"lsmem"
            | b"lscpu"
            | b"ginstall"
            | b"shred"
            | b"du"
            | b"df"
            | b"dircolors"
            | b"sync"
            | b"mknod"
            | b"mkfifo"
            | b"link"
            | b"unlink"
            | b"pwd"
            | b"pathchk"
            | b"truncate"
            | b"ls"
            | b"dir"
            | b"vdir"
            | b"cp"
            | b"mv"
            | b"ln"
            | b"install"
            | b"rm"
            | b"touch"
            | b"chmod"
            | b"chown"
            | b"chgrp"
            | b"getfacl"
            | b"setfacl"
            | b"chacl"
            | b"getfattr"
            | b"setfattr"
            | b"attr"
            | b"mkdir"
            | b"rmdir"
            | b"mktemp"
            | b"basename"
            | b"dirname"
            | b"readlink"
            | b"realpath"
            | b"stat"
    )
}

fn is_text_applet(name: &[u8]) -> bool {
    matches!(
        name,
        b"more"
            | b"less"
            | b"pr"
            | b"ptx"
            | b"csplit"
            | b"shuf"
            | b"factor"
            | b"fmt"
            | b"tac"
            | b"nl"
            | b"numfmt"
            | b"split"
            | b"expand"
            | b"unexpand"
            | b"fold"
            | b"seq"
            | b"tee"
            | b"dd"
            | b"echo"
            | b"printf"
            | b"yes"
            | b"cat"
            | b"head"
            | b"tail"
            | b"wc"
            | b"tsort"
            | b"paste"
            | b"cut"
            | b"comm"
            | b"uniq"
            | b"sort"
            | b"tr"
            | b"join"
            | b"od"
    )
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
    match name {
        b"rustbox-primitives" => {
            if rest.is_empty() {
                Err("missing applet name".into())
            } else {
                primitives(rest)
            }
        }
        b"setsid" | b"setpriv" | b"time" | b"lsns" | b"top" | b"pmap" | b"fuser" | b"iostat" | b"getcap" | b"setcap" | b"efibootmgr" | b"efivar" | b"rsync" | b"dmidecode" | b"rfkill" | b"wdctl" | b"capsh" | b"mcookie" | b"keyctl" => process_more::run(name, rest),
        b"bridge" | b"tc" | b"ethtool" => ip::links(name, rest),
        b"findfs" | b"blockdev" | b"fallocate" | b"blkdiscard" | b"zramctl" | b"partx" | b"dumpe2fs" | b"e2label" | b"lsusb" | b"mdev" => storage_more::run(name, rest),
        b"pidof" => processes::pidof(rest),
        b"renice" | b"run-parts" => process_more::run(name, rest),
        b"switch_root" | b"pivot_root" => mounts::handoff(name, rest),
        b"hexdump" | b"xxd" | b"rev" | b"column" | b"uuidgen" | b"uuidparse" | b"clear" | b"reset" | b"man" | b"nroff" | b"vi" | b"gpgv" | b"cal" | b"ncal" | b"script" | b"utmpdump" => console_more::run(name, rest),
        b"ntpdig" | b"hwclock" => clocks::run(name, rest),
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
