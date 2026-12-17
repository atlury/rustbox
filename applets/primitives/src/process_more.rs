// SPDX-License-Identifier: GPL-3.0-or-later
//! Process launchers, accounting and read-only kernel snapshots.
mod admin;
mod efi;
mod jobs;
mod privs;
mod reports;
mod rsync;
use super::system;
use super::{options, scheduler::execute, stream, write_fd};
use alloc::{format, string::String};
use rustbox_sys::primitives::{Access, Sys, process_more as linux};

pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let sys = Sys::confine(Access::Env)?;
    match name {
        b"dmidecode" | b"wdctl" | b"rfkill" | b"capsh" | b"mcookie" | b"keyctl" => {
            admin::run(&sys, name, args)
        }
        b"run-parts" => jobs::parts(&sys, args),
        b"renice" => jobs::renice(&sys, args),
        b"rsync" => rsync::run(sys, args),
        b"efibootmgr" | b"efivar" => efi::run(name == b"efibootmgr", args),
        b"lsns" => reports::lsns(args),
        b"fuser" => reports::fuser(args),
        b"top" => reports::top(&sys, args),
        b"pmap" => reports::pmap(args),
        b"iostat" => reports::iostat(args),
        b"setcap" | b"getcap" => privs::caps(sys, name == b"setcap", args),
        b"setpriv" => privs::drop_privs(&sys, args),
        b"setsid" => {
            let p = options(
                args,
                &[(b'f', b"fork"), (b'w', b"wait"), (b'c', b"ctty")],
                true,
                b"",
            )?;
            if p.info(b"setsid [-cfw] COMMAND [ARG...]\n")? {
                return Ok(());
            }
            if p.operands.is_empty() {
                return Err("missing command".into());
            }
            let has = |f| p.flags.contains(&f);
            linux::session(&sys, has(b'f'), has(b'w'), has(b'c'))?;
            execute(&sys, &p.operands)
        }
        b"time" => {
            let p = options(args, &[(b'p', b"portability")], true, b"")?;
            if p.info(b"time [-p] COMMAND [ARG...]\n")? {
                return Ok(());
            }
            if p.operands.is_empty() {
                return Err("missing command".into());
            }
            let before = linux::usage()?;
            let code = match sys.run_command(&p.operands) {
                Ok(c) => c,
                Err(e) => {
                    let _ = write_fd(2, format!("time: exec: Linux errno {e}\n").as_bytes());
                    if e == 2 { 127 } else { 126 }
                }
            };
            for ((t, s), label) in linux::usage()?
                .into_iter()
                .zip(before)
                .zip(["real", "user", "sys"])
            {
                let ms = (t.saturating_sub(s) + 500) / 1000;
                if let Err(e) = write_fd(
                    2,
                    format!("{label} {}.{:03}\n", ms / 1000, ms % 1000).as_bytes(),
                ) && code == 0
                {
                    return Err(e);
                }
            }
            stream::exit(code)
        }
        _ => Err("unknown process command".into()),
    }
}
