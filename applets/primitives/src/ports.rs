// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::string::String;
use rustbox_sys::{
    primitives::{Access, Sys},
    stream,
};
#[path = "../ports/date.rs"]
pub(super) mod date;
#[path = "../ports/dd.rs"]
mod dd;
#[path = "../ports/echo.rs"]
mod echo;
#[path = "../ports/env.rs"]
mod env;
#[path = "../ports/file_cmd.rs"]
mod file_cmd;
#[path = "../ports/findutils.rs"]
mod findutils;
#[path = "../ports/locate.rs"]
mod locate;
#[path = "../ports/expand.rs"]
mod expand;
#[path = "../ports/expr.rs"]
mod expr;
#[path = "../ports/fold.rs"]
mod fold;
#[path = "../ports/groups.rs"]
mod groups;
#[path = "../ports/id.rs"]
mod id;
#[path = "../ports/nproc.rs"]
mod nproc;
#[path = "../ports/printenv.rs"]
mod printenv;
#[path = "../ports/printf.rs"]
mod printf;
#[path = "../ports/seq.rs"]
mod seq;
#[path = "../ports/sleep.rs"]
mod sleep;
#[path = "../ports/tee.rs"]
mod tee;
#[path = "../ports/test_applet.rs"]
mod test_applet;
#[path = "../ports/true_false.rs"]
mod true_false;
#[path = "../ports/ul_getopt.rs"]
mod ul_getopt;
#[path = "../ports/uname_arch.rs"]
mod uname_arch;
#[path = "../ports/unexpand.rs"]
mod unexpand;
#[path = "../ports/whoami.rs"]
mod whoami;
#[path = "../ports/yes.rs"]
mod yes;
macro_rules! pin_attrs {
    ($sys:expr,$paths:expr,$op:expr,$rec:expr,$follow:expr,$children:expr) => {
        pin_attrs!($sys, $paths, $op, $rec, $follow, $children, None)
    };
    ($sys:expr,$paths:expr,$op:expr,$rec:expr,$follow:expr,$children:expr,$guard:expr) => {
        if let Err(e) = $sys.attr_inputs($paths, $op, $rec, $follow, $children, $guard) {
            let _ = $sys.write_stderr(e.as_bytes());
            let _ = $sys.write_stderr(b"\n");
            return 1;
        }
    };
}
macro_rules! read_meta_stdin {
    ($sys:expr) => {
        match Sys::named_read(b"-") {
            Ok(data) => data,
            Err(_) => {
                let _ = $sys.write_stderr(b"cannot read standard input\n");
                return 1;
            }
        }
    };
}
#[path = "../ports/acl_tools.rs"]
mod acl_tools;
#[path = "../ports/attr_tools.rs"]
mod attr_tools;
#[path = "../ports/chmod.rs"]
mod chmod;
#[path = "../ports/chown_common.rs"]
mod chown_common;
#[path = "../ports/copy_common.rs"]
pub(super) mod copy_common;
#[path = "../ports/cp.rs"]
mod cp;
#[path = "../ports/install.rs"]
mod install;
#[path = "../ports/kill.rs"]
mod kill;
#[path = "../ports/dircolors.rs"]
mod dircolors;
#[path = "../ports/df.rs"]
pub(crate) mod df;
#[path = "../ports/du.rs"]
mod du;
#[path = "../ports/link.rs"]
mod link;
#[path = "../ports/ln.rs"]
mod ln;
#[path = "../ports/ls.rs"]
mod ls;
#[path = "../ports/mkdir.rs"]
mod mkdir;
#[path = "../ports/mkfifo.rs"]
mod mkfifo;
#[path = "../ports/shred.rs"]
mod shred;
#[path = "../ports/mknod.rs"]
mod mknod;
#[path = "../ports/timeout.rs"]
mod timeout;
#[path = "../ports/nice.rs"]
mod nice;
#[path = "../ports/chroot.rs"]
mod chroot;
#[path = "../ports/nohup.rs"]
mod nohup;
#[path = "../ports/mktemp.rs"]
pub(crate) mod mktemp;
#[path = "../ports/mv.rs"]
mod mv;
#[path = "../ports/nl.rs"]
mod nl;
#[path = "../ports/numfmt.rs"]
mod numfmt;
#[path = "../ports/pathchk.rs"]
mod pathchk;
#[path = "../ports/pwd.rs"]
mod pwd;
#[path = "../ports/rm.rs"]
mod rm;
#[path = "../ports/rmdir.rs"]
mod rmdir;
#[path = "../ports/split.rs"]
mod split;
#[path = "../ports/sync.rs"]
mod sync;
#[path = "../ports/tac.rs"]
mod tac;
#[path = "../ports/touch.rs"]
mod touch;
#[path = "../ports/truncate.rs"]
mod truncate;
#[path = "../ports/stty.rs"]
mod stty;
#[path = "../ports/tty.rs"]
mod tty;
#[path = "../ports/unlink.rs"]
mod unlink;
type Main = fn(&[u8], &[&[u8]], &mut Sys) -> i32;

const FS_PORTS: &[(&[u8], Access, Main)] = &[
    (b"attr", Access::NamedInputs, attr_tools::run_attr),
    (b"chacl", Access::NamedInputs, acl_tools::run_chacl),
    (b"chgrp", Access::NamedInputs, chown_common::run_chgrp),
    (b"chmod", Access::NamedInputs, chmod::run),
    (b"chown", Access::NamedInputs, chown_common::run_chown),
    (b"cp", Access::NamedInputs, cp::run),
    (b"df", Access::NamedInputs, df::run),
    (b"dir", Access::NamedInputs, ls::run_ls),
    (b"dircolors", Access::NamedInputs, dircolors::run),
    (b"du", Access::NamedInputs, du::run),
    (b"getfacl", Access::NamedInputs, acl_tools::run_getfacl),
    (b"getfattr", Access::NamedInputs, attr_tools::run_getfattr),
    // command() resolves ginstall before both startup and dispatch.
    (b"install", Access::NamedInputs, install::run),
    (b"link", Access::NamedInputs, link::run),
    (b"ln", Access::NamedInputs, ln::run),
    (b"ls", Access::NamedInputs, ls::run_ls),
    (b"mkdir", Access::NamedInputs, mkdir::run),
    (b"mkfifo", Access::NamedInputs, mkfifo::run),
    (b"mknod", Access::NamedInputs, mknod::run),
    (b"mktemp", Access::NamedInputs, mktemp::run),
    (b"mv", Access::NamedInputs, mv::run),
    (b"pathchk", Access::Metadata, pathchk::run),
    (b"pwd", Access::Metadata, pwd::run),
    (b"rm", Access::NamedInputs, rm::run),
    (b"rmdir", Access::NamedInputs, rmdir::run),
    (b"setfacl", Access::NamedInputs, acl_tools::run_setfacl),
    (b"setfattr", Access::NamedInputs, attr_tools::run_setfattr),
    (b"shred", Access::NamedInputs, shred::run),
    (b"sync", Access::NamedInputs, sync::run),
    (b"touch", Access::NamedInputs, touch::run),
    (b"truncate", Access::NamedInputs, truncate::run),
    (b"unlink", Access::NamedInputs, unlink::run),
    (b"vdir", Access::NamedInputs, ls::run_ls),
];

const TEXT_PORTS: &[(&[u8], Access, Main)] = &[
    (b"dd", Access::Dd, dd::run),
    (b"echo", Access::Output, echo::run),
    (b"expand", Access::NamedInputs, expand::run),
    (b"fold", Access::NamedInputs, fold::run),
    (b"nl", Access::NamedInputs, nl::run),
    (b"numfmt", Access::NamedInputs, numfmt::run),
    (b"printf", Access::Output, printf::run),
    (b"seq", Access::Output, seq::run),
    (b"split", Access::NamedInputs, split::run),
    (b"tac", Access::NamedInputs, tac::run),
    (b"tee", Access::Tee, tee::run),
    (b"unexpand", Access::NamedInputs, unexpand::run),
    (b"yes", Access::Output, yes::run),
];

const ENV_PORTS: &[(&[u8], Access, Main)] = &[
    (b"[", Access::Predicate, test_applet::run_bracket),
    (b"arch", Access::Uname, uname_arch::run_arch),
    (b"chroot", Access::Env, chroot::run),
    (b"date", Access::Date, date::run),
    (b"env", Access::Env, env::run),
    (b"expr", Access::Output, expr::run),
    (b"false", Access::Output, true_false::run_false),
    (b"file", Access::Search, file_cmd::run_file),
    (b"find", Access::Search, findutils::run_find_applet),
    (b"getopt", Access::Output, ul_getopt::run),
    (b"groups", Access::Identity, groups::run),
    (b"id", Access::Identity, id::run),
    (b"kill", Access::Signal, kill::run),
    (b"nice", Access::Env, nice::run),
    (b"nohup", Access::Env, nohup::run),
    (b"nproc", Access::Processors, nproc::run),
    (b"printenv", Access::Output, printenv::run),
    (b"sleep", Access::Sleep, sleep::run),
    (b"stty", Access::NamedInputs, stty::run),
    (b"test", Access::Predicate, test_applet::run),
    (b"timeout", Access::Env, timeout::run),
    (b"true", Access::Output, true_false::run_true),
    (b"tty", Access::TerminalName, tty::run),
    (b"uname", Access::Uname, uname_arch::run_uname),
    (b"whoami", Access::Identity, whoami::run),
    (b"xargs", Access::Env, findutils::run_xargs_applet),
];

#[inline(never)]
fn dispatch_port(
    table: &[(&[u8], Access, Main)],
    name: &[u8],
    args: &[&[u8]],
    unknown: &'static str,
) -> Result<(), String> {
    let idx = table
        .binary_search_by_key(&name, |&(k, _, _)| k)
        .map_err(|_| String::from(unknown))?;
    let (_, access, main) = table[idx];
    invoke(access, main, name, args)
}

pub(super) fn filesystem(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    dispatch_port(FS_PORTS, name, args, "unknown filesystem primitive")
}

pub(super) fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    dispatch_port(TEXT_PORTS, name, args, "unknown text primitive")
}

pub(super) fn environment(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    match name {
        b"locate" => locate::locate(args),
        b"updatedb" => locate::updatedb(args),
        _ => dispatch_port(ENV_PORTS, name, args, "rustbox-env: unknown applet"),
    }
}

#[inline(never)]
fn invoke(access: Access, main: Main, name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let mut sys = Sys::confine(access)?;
    let rc = main(name, args, &mut sys);
    if rc != 0 {
        stream::exit(rc)
    }
    Ok(())
}

#[path = "../ports/cksum.rs"]
mod cksum;
pub(super) fn hash(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    match name {
        b"cksum" | b"b2sum" | b"md5sum" | b"sha1sum" | b"sha224sum" | b"sha256sum"
        | b"sha384sum" | b"sha512sum" => invoke(Access::NamedInputs, cksum::run_applet, name, args),
        _ => Err("rustbox-hash: unknown applet".into()),
    }
}

#[path = "../ports/base64.rs"]
mod base_codec;
pub(super) fn encode(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    match name {
        b"basenc" | b"base32" | b"base64" => invoke(Access::NamedInputs, base_codec::run, name, args),
        _ => Err("rustbox-encode: unknown applet".into()),
    }
}

pub(super) fn local_zone(sys: &Sys) -> rustbox_core::tz_datetime::TzRule {
    use rustbox_core::tz_datetime::{TzRule,load_tz_rule};
    if let Some(spec)=sys.env_var(b"TZ") {
        load_tz_rule(&spec,&mut |p| Sys::zone_file(p).ok())
    } else if let Ok(b)=Sys::timezone_bytes(b"/etc/localtime") {
        TzRule::from_env_or_zoneinfo(b"localtime",Some(&b))
    } else { TzRule::utc() }
}
pub(super) fn local_clock(sys:&Sys, now:i64) -> i64 {
    now.saturating_add(i64::from(local_zone(sys).resolve_utc(now).0))
}

#[cfg(test)]
pub(super) fn assert_port_tables_sorted() {
    for tbl in [FS_PORTS, TEXT_PORTS, ENV_PORTS] {
        for w in tbl.windows(2) {
            assert!(
                w[0].0 < w[1].0,
                "unsorted port entries: {:?} >= {:?}",
                core::str::from_utf8(w[0].0),
                core::str::from_utf8(w[1].0)
            );
        }
    }
}
