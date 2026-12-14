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
#[path = "../ports/chgrp.rs"]
mod chgrp;
#[path = "../ports/chmod.rs"]
mod chmod;
#[path = "../ports/chown.rs"]
mod chown;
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
pub(super) fn filesystem(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let main: Main = match name {
        b"pwd" => return invoke(Access::Metadata, pwd::run, name, args),
        b"pathchk" => return invoke(Access::Metadata, pathchk::run, name, args),
        b"sync" => sync::run,
        b"df" => df::run,
        b"du" => du::run,
        b"dircolors" => dircolors::run,
        b"mkfifo" => mkfifo::run,
        b"shred" => shred::run,
        b"mknod" => mknod::run,
        b"link" => link::run,
        b"unlink" => unlink::run,
        b"truncate" => truncate::run,
        b"ls" | b"dir" | b"vdir" => ls::run_ls,
        b"ln" => ln::run,
        b"cp" => cp::run,
        b"mv" => mv::run,
        b"install" => install::run,
        b"rm" => rm::run,
        b"touch" => touch::run,
        b"chmod" => chmod::run,
        b"chown" => chown::run,
        b"chgrp" => chgrp::run,
        b"getfacl" => acl_tools::run_getfacl,
        b"setfacl" => acl_tools::run_setfacl,
        b"chacl" => acl_tools::run_chacl,
        b"getfattr" => attr_tools::run_getfattr,
        b"setfattr" => attr_tools::run_setfattr,
        b"attr" => attr_tools::run_attr,
        b"mkdir" => mkdir::run,
        b"rmdir" => rmdir::run,
        b"mktemp" => mktemp::run,
        _ => return Err("unknown filesystem primitive".into()),
    };
    invoke(Access::NamedInputs, main, name, args)
}
type Main = fn(&[u8], &[&[u8]], &mut Sys) -> i32;
pub(super) fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    match name {
        b"tac" => return invoke(Access::NamedInputs, tac::run, name, args),
        b"nl" => return invoke(Access::NamedInputs, nl::run, name, args),
        b"numfmt" => return invoke(Access::NamedInputs, numfmt::run, name, args),
        b"fold" => return invoke(Access::NamedInputs, fold::run, name, args),
        b"unexpand" => return invoke(Access::NamedInputs, unexpand::run, name, args),
        b"expand" => return invoke(Access::NamedInputs, expand::run, name, args),
        b"split" => return invoke(Access::NamedInputs, split::run, name, args),
        b"dd" => return invoke(Access::Dd, dd::run, name, args),
        b"tee" => return invoke(Access::Tee, tee::run, name, args),
        _ => {}
    }
    let main: Main = match name {
        b"seq" => seq::run,
        b"printf" => printf::run,
        b"echo" => echo::run,
        b"yes" => yes::run,
        _ => return Err("unknown text primitive".into()),
    };
    invoke(Access::Output, main, name, args)
}
pub(super) fn environment(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let (access, main): (Access, Main) = match name {
        b"getopt" => (Access::Output, ul_getopt::run),
        b"nohup" => (Access::Env, nohup::run),
        b"chroot" => (Access::Env, chroot::run),
        b"timeout" => (Access::Env, timeout::run),
        b"nice" => (Access::Env, nice::run),
        b"stty" => (Access::NamedInputs,stty::run),
        b"tty" => (Access::TerminalName, tty::run),
        b"kill" => (Access::Signal, kill::run),
        b"arch" => (Access::Uname, uname_arch::run_arch),
        b"groups" => (Access::Identity, groups::run),
        b"whoami" => (Access::Identity, whoami::run),
        b"printenv" => (Access::Output, printenv::run),
        b"locate"=>return locate::locate(args),
        b"updatedb"=>return locate::updatedb(args),
        b"find" => (Access::Search,findutils::run_find_applet),
        b"xargs" => (Access::Env,findutils::run_xargs_applet),
        b"file" => (Access::Search,file_cmd::run_file),
        b"env" => (Access::Env, env::run),
        b"id" => (Access::Identity, id::run),
        b"date" => (Access::Date, date::run),
        b"expr" => (Access::Output, expr::run),
        b"true" => (Access::Output, true_false::run_true),
        b"false" => (Access::Output, true_false::run_false),
        b"test" => (Access::Predicate, test_applet::run),
        b"[" => (Access::Predicate, test_applet::run_bracket),
        b"nproc" => (Access::Processors, nproc::run),
        b"sleep" => (Access::Sleep, sleep::run),
        b"uname" => (Access::Uname, uname_arch::run_uname),
        _ => return Err("rustbox-env: unknown applet".into()),
    };
    invoke(access, main, name, args)
}
#[inline(always)]
fn invoke(access: Access, main: Main, name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let mut sys = Sys::confine(access)?;
    let rc = main(name, args, &mut sys);
    if rc != 0 {
        stream::exit(rc)
    }
    Ok(())
}

#[path = "../ports/b2sum.rs"]
mod b2sum;
#[path = "../ports/cksum.rs"]
mod cksum;
pub(super) fn hash(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let main: Main = match name {
        b"cksum" => cksum::run,
        b"b2sum" => b2sum::run,
        b"md5sum" => cksum::run_md5sum,
        b"sha1sum" => cksum::run_sha1sum,
        b"sha224sum" => cksum::run_sha224sum,
        b"sha256sum" => cksum::run_sha256sum,
        b"sha384sum" => cksum::run_sha384sum,
        b"sha512sum" => cksum::run_sha512sum,
        _ => return Err("rustbox-hash: unknown applet".into()),
    };
    invoke(Access::NamedInputs, main, name, args)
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
    } else if let Ok(b)=Sys::named_read(b"/etc/localtime") {
        TzRule::from_env_or_zoneinfo(b"localtime",Some(&b))
    } else { TzRule::utc() }
}
pub(super) fn local_clock(sys:&Sys, now:i64) -> i64 {
    now.saturating_add(i64::from(local_zone(sys).resolve_utc(now).0))
}
