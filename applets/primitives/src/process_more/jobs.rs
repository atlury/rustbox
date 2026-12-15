// SPDX-License-Identifier: GPL-3.0-or-later
//! Process priorities and ordered maintenance scripts.
use super::*;
use alloc::vec::Vec;
use rustbox_core::fxhash::FxSet;
use linux::Priority;

pub(super) fn renice(sys: &Sys, args: &[&[u8]]) -> Result<(), String> {
    let Some((&first, rest)) = args.split_first() else {
        return Err("expected priority and identifiers".into());
    };
    if matches!(first, b"--help" | b"-h" | b"--version") {
        let help = [b"--help".as_slice()];
        options(if first == b"-h" { &help } else { args }, &[], false, b"")?
            .info(b"renice [-n|--relative|--priority] PRIORITY [-p|-g|-u] ID...\n")?;
        return Ok(());
    }
    let posix = || sys.env_var(b"POSIXLY_CORRECT").is_some();
    let (relative, amount, ids) = match first {
        b"-n" | b"--priority" | b"--relative" => {
            let (&n, targets) = rest.split_first().ok_or("missing priority")?;
            (
                first == b"--relative" || first == b"-n" && posix(),
                n,
                targets,
            )
        }
        _ if let Some(n) = first.strip_prefix(b"-n") => (posix(), n, rest),
        _ if let Some(n) = first.strip_prefix(b"--relative=") => (true, n, rest),
        _ => (
            false,
            first.strip_prefix(b"--priority=").unwrap_or(first),
            rest,
        ),
    };
    let number = |s: &[u8]| {
        core::str::from_utf8(s)
            .ok()
            .and_then(|n| n.parse::<i32>().ok())
    };
    let amount = number(amount).ok_or("invalid priority")?;
    let mut kind = Priority::Process;
    let mut targets = Vec::new();
    let mut users = None;
    let mut need_id = true;
    for &id in ids {
        kind = match id {
            b"-p" | b"--pid" => Priority::Process,
            b"-g" | b"--pgrp" => Priority::Group,
            b"-u" | b"--user" => Priority::User,
            _ => {
                let id = if let Some(n) = number(id).filter(|&n| n >= 0) {
                    n as u32
                } else if matches!(kind, Priority::User) && !id.starts_with(b"-") {
                    let db = users
                        .get_or_insert_with(|| sys.env_file(b"/etc/passwd").unwrap_or_default());
                    rustbox_core::passwd::lookup_passwd_by_name(db, id)
                        .ok_or("unknown user")?
                        .uid
                } else {
                    return Err("expected nonnegative identifier".into());
                };
                targets.push((kind, id));
                need_id = false;
                continue;
            }
        };
        need_id = true
    }
    if need_id {
        return Err("missing identifier".into());
    }
    linux::seal_priority()?;
    let mut failed = false;
    for (kind, id) in targets {
        let desc = match kind {
            Priority::Process => "process ID",
            Priority::Group => "process group ID",
            Priority::User => "user ID",
        };
        let result = kind.get(id).and_then(|old| {
            let n = if relative {
                old.saturating_add(amount)
            } else {
                amount
            }
            .clamp(-20, 19);
            kind.set(id, n)?;
            Ok((old, n))
        });
        match result {
            Ok((old, n)) => write_fd(
                1,
                format!("{id} ({desc}) old priority {old}, new priority {n}\n").as_bytes(),
            )?,
            Err(e) => {
                failed = true;
                write_fd(
                    2,
                    format!("renice: {id} ({desc}): Linux errno {e}\n").as_bytes(),
                )?
            }
        }
    }
    if failed {
        stream::exit(1)
    }
    Ok(())
}

pub(super) fn parts(sys: &Sys, args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b't', b"test"),
            (b'l', b"list"),
            (b'v', b"verbose"),
            (b'r', b"reverse"),
            (b'e', b"exit-on-error"),
            (b'a', b"arg"),
            (b'u', b"umask"),
            (128, b"regex"),
        ],
        false,
        &[b'a', b'u', 128],
    )?;
    if p.info(b"run-parts [-t|-l] [-rve] [-a ARG] [-u MASK] [--regex ERE] DIRECTORY...\n")? {
        return Ok(());
    }
    let has = |c| p.flags.contains(&c);
    if p.operands.is_empty() || has(b't') && has(b'l') {
        return Err("expected script directory and one execution mode".into());
    }
    let mut mask = 0o22;
    let mut args = Vec::new();
    let mut regex = None;
    for (k, v) in p.values {
        match k {
            b'u' => {
                mask = core::str::from_utf8(v)
                    .ok()
                    .and_then(|s| u32::from_str_radix(s, 8).ok())
                    .filter(|&m| m <= 0o777)
                    .ok_or("invalid umask")?
            }
            b'a' => args.push(v),
            _ => {
                use rustbox_sedes::compat::{RegexSyntax, compile_regex_icase};
                regex = Some(
                    compile_regex_icase(v, RegexSyntax::PosixExtended, false)
                        .map_err(|_| "invalid regular expression")?,
                );
            }
        }
    }
    let list = has(b'l');
    let mut seen = FxSet::new();
    let mut jobs = Vec::new();
    for dir in p.operands {
        let (root, names) = linux::Parts::open(dir)?;
        for name in names {
            let matches = match &regex {
                Some(re) => re.find_next_captures(&name, 0, false).is_some(),
                None => name
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(c)),
            };
            if matches
                && !seen.contains(&name)
                && let Some(prog) = root.program(&name, list)?
            {
                let full = crate::ports::copy_common::join_path(dir, &name);
                seen.insert(name.clone());
                jobs.push((name, prog, full));
            }
        }
    }
    drop(seen);
    jobs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    if has(b'r') {
        jobs.reverse();
    }
    let mut failed = false;
    for (_, program, path) in jobs {
        if list || has(b't') {
            write_fd(1, &path)?;
            write_fd(1, b"\n")?;
            continue;
        }
        if has(b'v') {
            write_fd(2, b"run-parts: executing ")?;
            write_fd(2, &path)?;
            write_fd(2, b"\n")?;
        }
        let mut argv = alloc::vec![path.as_slice()];
        argv.extend_from_slice(&args);
        let reason = match program.run(sys, &argv, mask) {
            Ok(0) => continue,
            Ok(n) => format!("exit status {n}"),
            Err(e) => format!("Linux errno {e}"),
        };
        failed = true;
        write_fd(2, b"run-parts: ")?;
        write_fd(2, &path)?;
        write_fd(2, format!(": {reason}\n").as_bytes())?;
        if has(b'e') {
            break;
        }
    }
    if failed {
        stream::exit(1)
    }
    Ok(())
}
