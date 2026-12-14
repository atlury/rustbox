// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, ports::df::read_mounts, stream, write_fd};
use alloc::{format, string::String, vec::Vec};
use rustbox_init_core::fstab::{self, Entry};
use rustbox_sys::{
    paths::{Cache, Paths, Status},
    primitives::{Access, Sys},
};

fn line(parts: &[&[u8]]) -> Result<(), String> {
    for part in parts {
        write_fd(1, part)?;
    }
    write_fd(1, b"\n")
}

fn status(paths: &Paths, name: &[u8], follow: bool) -> Result<Status, String> {
    paths
        .pin(name, follow)
        .and_then(|p| p.extended(Cache::Default))
        .map_err(|e| format!("mount status: Linux errno {e}"))
}

fn is_mount(st: &Status) -> Result<bool, String> {
    const ROOT: u64 = 0x2000; // STATX_ATTR_MOUNT_ROOT
    if st.stx_attributes_mask & ROOT == 0 {
        return Err("mount root status unavailable".into());
    }
    Ok(st.stx_attributes & ROOT != 0)
}

pub fn point(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'q', b"quiet"),
            (b'd', b"fs-devno"),
            (b'x', b"devno"),
            (128, b"nofollow"),
        ],
        false,
        &[],
    )?;
    if p.info(b"mountpoint [-qdx] [--nofollow] PATH\n")? {
        return Ok(());
    }
    let [name] = p.operands.as_slice() else {
        return Err("mountpoint: expected a path".into());
    };
    let has = |c| p.flags.contains(&c);
    if has(b'x') && has(b'd') {
        return Err("conflicting device modes".into());
    }
    let paths = Paths::confine()?;
    let st = match status(&paths, name, !has(128)) {
        Err(_) if has(b'q') => stream::exit(1),
        st => st?,
    };
    let block = has(b'x');
    let yes = if block {
        st.stx_mode & 0o170000 == 0o060000
    } else {
        is_mount(&st)?
    };
    if !has(b'q') {
        if block && yes {
            line(&[format!("{}:{}", st.stx_rdev_major, st.stx_rdev_minor).as_bytes()])?;
        } else if block {
            write_fd(2, b"mountpoint: not a block device\n")?;
        } else if yes && has(b'd') {
            line(&[format!("{}:{}", st.stx_dev_major, st.stx_dev_minor).as_bytes()])?;
        } else {
            line(&[
                name,
                if yes {
                    b" is a mountpoint"
                } else {
                    b" is not a mountpoint"
                },
            ])?;
        }
    }
    if !yes {
        stream::exit(32)
    }
    Ok(())
}

pub(super) fn append_field(row: &mut Vec<u8>, field: &[u8], raw: bool) {
    for &byte in field {
        if raw && (byte <= b' ' || byte == b'\\' || byte == 127) {
            row.extend(format!("\\x{byte:02x}").as_bytes());
        } else {
            row.push(byte);
        }
    }
}

pub fn find(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'n', b"noheadings"),
            (b'r', b"raw"),
            (b'l', b"list"),
            (b'f', b"first-only"),
            (b'o', b"output"),
            (b'T', b"target"),
            (b'M', b"mountpoint"),
            (b'S', b"source"),
            (b't', b"types"),
        ],
        false,
        b"oTMSt",
    )?;
    if p.info(b"findmnt [-nrfl] [-o COLUMNS] [-T PATH|-M TARGET|-S SOURCE] [-t TYPES]\n")? {
        return Ok(());
    }
    let value = |key| p.values.iter().rev().find(|(k, _)| *k == key).map(|v| v.1);
    let columns = value(b'o').unwrap_or(b"TARGET,SOURCE,FSTYPE,OPTIONS");
    let exact = value(b'M');
    let containing = value(b'T');
    let source = value(b'S');
    if p.operands.len() + [exact, containing, source].iter().flatten().count() > 1 {
        return Err("findmnt: conflicting selectors".into());
    }
    let (data, paths) = Sys::disk_usage_inputs(false)?;
    let id = if let Some(name) = exact.or(containing) {
        let st = status(&paths, name, true)?;
        if exact.is_some() && !is_mount(&st)? {
            stream::exit(1);
        }
        Some(st.stx_mnt_id)
    } else {
        None
    };
    let mut found = false;
    for m in read_mounts(&data) {
        if id.is_some_and(|i| i != m.id)
            || source.is_some_and(|s| s != m.source)
            || p.operands
                .first()
                .is_some_and(|&n| n != m.target && n != m.source)
            || value(b't').is_some_and(|types| !types.split(|&b| b == b',').any(|t| t == m.fstype))
        {
            continue;
        }
        let mut row = Vec::new();
        for col in columns.split(|&b| b == b',') {
            if !row.is_empty() {
                row.push(b' ');
            }
            match col {
                b"TARGET" | b"SOURCE" | b"FSTYPE" | b"OPTIONS" => {
                    let field = match col {
                        b"TARGET" => &m.target,
                        b"SOURCE" => &m.source,
                        b"FSTYPE" => &m.fstype,
                        _ => &m.options,
                    };
                    append_field(&mut row, field, p.flags.contains(&b'r'));
                }
                b"ID" => row.extend(format!("{}", m.id).as_bytes()),
                b"MAJ:MIN" => {
                    let (a, b) = m.dev_maj_min.ok_or("missing device number")?;
                    row.extend(format!("{a}:{b}").as_bytes());
                }
                _ => return Err("findmnt: unsupported column".into()),
            }
        }
        if !found && !p.flags.contains(&b'n') {
            line(&[&columns
                .iter()
                .map(|&b| if b == b',' { b' ' } else { b })
                .collect::<Vec<_>>()])?;
        }
        line(&[&row])?;
        found = true;
        if p.flags.contains(&b'f') {
            break;
        }
    }
    if !found {
        stream::exit(1)
    }
    Ok(())
}

pub fn mount(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'a', b"all"),
            (b'T', b"fstab"),
            (b't', b"types"),
            (b'o', b"options"),
            (b'r', b"read-only"),
            (b'w', b"rw"),
            (b'M', b"move"),
            (b'B', b"bind"),
            (b'R', b"rbind"),
            (b'v', b"verbose"),
            (b'f', b"fake"),
            (b'n', b"no-mtab"),
        ],
        false,
        b"Tto",
    )?;
    if p.info(b"mount --move SOURCE TARGET\nmount [-t TYPE] [-o OPTIONS] SOURCE TARGET | mount [-a] [-T FSTAB] [TARGET]\n")? {
        return Ok(());
    }
    let value = |key| p.values.iter().rev().find(|(k, _)| *k == key).map(|v| v.1);
    if p.flags.contains(&b'M') {
        let [source, target] = p.operands.as_slice() else {
            return Err("mount --move requires two paths".into());
        };
        if p.flags
            .iter()
            .any(|c| !matches!(c, b'M' | b'n' | b'v' | b'f'))
        {
            return Err("mount --move cannot be combined with other operations".into());
        }
        if !p.flags.contains(&b'f') {
            Sys::confine(Access::Mount)?.move_mount(source, target)?;
        }
        return if p.flags.contains(&b'v') {
            line(&[source, b" moved to ", target])
        } else {
            Ok(())
        };
    }
    let kind = value(b't');
    let all = p.flags.contains(&b'a');
    let accepts = |fs: &[u8]| kind.is_none_or(|k| k.split(|&c| c == b',').any(|t| t == fs));
    if p.operands.is_empty() && !all {
        if p.flags.iter().any(|c| !matches!(c, b't' | b'v' | b'n')) {
            return Err("mount: missing operands".into());
        }
        let (data, _) = Sys::disk_usage_inputs(false)?;
        for m in read_mounts(&data) {
            if accepts(&m.fstype) {
                line(&[
                    &m.source, b" on ", &m.target, b" type ", &m.fstype, b" (", &m.options, b")",
                ])?;
            }
        }
        return Ok(());
    }
    let mut jobs = Vec::new();
    match p.operands.as_slice() {
        [src, dst] if !all => jobs.push(Entry {
            source: src.to_vec(),
            target: dst.to_vec(),
            kind: kind.unwrap_or_default().to_vec(),
            options: Default::default(),
            pass: 0,
        }),
        [] | [_] if all == p.operands.is_empty() => {
            let prep = Sys::confine(Access::Env)?;
            let table = prep
                .env_file(value(b'T').unwrap_or(b"/etc/fstab"))
                .map_err(|_| "cannot read fstab")?;
            let mounted = read_mounts(
                &prep
                    .env_file(b"/proc/self/mountinfo")
                    .map_err(|_| "cannot read mountinfo")?,
            );
            for entry in fstab::entries(&table) {
                let entry = entry?;
                if !accepts(&entry.kind) {
                    continue;
                }
                if all {
                    if !entry.automatic() || mounted.iter().any(|m| m.target == entry.target) {
                        continue;
                    }
                } else if entry.target != p.operands[0] && entry.source != p.operands[0] {
                    continue;
                }
                jobs.push(entry);
                if !all {
                    break;
                }
            }
            if !all && jobs.is_empty() {
                return Err("mount: no matching fstab entry".into());
            }
        }
        _ => return Err("mount: invalid operands".into()),
    }
    for job in &mut jobs {
        let mut values = p.values.iter().filter(|(flag, _)| *flag == b'o');
        for flag in &p.flags {
            job.options.extend(match flag {
                b'o' => values.next().ok_or("missing options")?.1,
                b'r' => b"ro",
                b'w' => b"rw",
                b'B' => b"bind",
                b'R' => b"rbind",
                _ => continue,
            });
        }
        job.options.validate()?;
        if !job.options.bind() && (job.kind.is_empty() || job.kind == b"auto") {
            return Err("mount: specify the filesystem type".into());
        }
        job.source = fstab::source_path(&job.source)?;
    }
    let mut images = Vec::new();
    for job in &mut jobs {
        if job.options.data.split(|b| *b == b',').any(|v| v == b"loop") {
            if !job.options.readonly() || job.options.bind() {
                return Err("loop mounts require a read-only filesystem".into());
            }
            job.options.data = job
                .options
                .data
                .split(|b| *b == b',')
                .filter(|v| *v != b"loop")
                .collect::<Vec<_>>()
                .join(&b',');
            if !p.flags.contains(&b'f') {
                let (image, device) = stream::MountedImage::open(&job.source)?;
                images.push(image);
                job.source = device;
            }
        }
    }
    let sys = Sys::confine(Access::Mount)?;
    let mut failed = false;
    for job in jobs {
        if !p.flags.contains(&b'f')
            && let Err(error) = sys.mount(
                &job.source,
                &job.target,
                &job.kind,
                job.options.flags,
                &job.options.data,
            )
        {
            if !job.options.nofail {
                failed = true;
                write_fd(2, format!("{error}\n").as_bytes())?;
            }
            continue;
        }
        if p.flags.contains(&b'v') {
            line(&[&job.source, b" on ", &job.target, b" type ", &job.kind])?;
        }
    }
    if failed {
        stream::exit(32)
    }
    Ok(())
}

pub fn unmount(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'l', b"lazy"),
            (b'n', b"no-mtab"),
            (b'v', b"verbose"),
            (b'a', b"all"),
            (b'r', b"read-only"),
            (b't', b"types"),
        ],
        false,
        b"t",
    )?;
    if p.info(b"umount [-lnrv] TARGET... | -a [-t TYPES]\n")? {
        return Ok(());
    }
    let has = |flag| p.flags.contains(&flag);
    let mut targets = p.operands;
    let table;
    if has(b'a') {
        if !targets.is_empty() {
            return Err("umount: unexpected target with -a".into());
        }
        let types = p.values.last().map(|pair| pair.1);
        let data = Sys::confine(Access::Env)?
            .env_file(b"/proc/self/mountinfo")
            .map_err(|_| "umount: cannot read mountinfo")?;
        table = read_mounts(&data);
        if table.is_empty() || table.len() != data.iter().filter(|&&c| c == b'\n').count() {
            return Err("umount: incomplete mount table".into());
        }
        if types.is_some() {
            let mut seen = alloc::collections::BTreeSet::new();
            if table.iter().any(|m| !seen.insert(&m.target)) {
                return Err("umount: ambiguous type selection on stacked mounts".into());
            }
        }
        // Preserve the root and live device, process and kernel interfaces.
        // Reverse stack order for equal paths, then put children before parents.
        for m in table.iter().rev() {
            if !matches!(
                m.target.as_slice(),
                b"/" | b"/dev" | b"/dev/pts" | b"/proc" | b"/sys"
            ) && types.is_none_or(|list| list.split(|&c| c == b',').any(|t| t == m.fstype))
            {
                targets.push(&m.target);
            }
        }
        targets.sort_by_key(|t| core::cmp::Reverse(t.iter().filter(|&&c| c == b'/').count()));
    } else if targets.is_empty() || has(b't') {
        return Err("umount: expected targets or -a".into());
    }
    let sys = Sys::confine(if has(b'r') {
        Access::UnmountReadOnly
    } else {
        Access::Unmount
    })?;
    let mut failed = false;
    for target in targets {
        match sys.unmount(target, has(b'l'), has(b'r')) {
            Err(e) => {
                failed = true;
                write_fd(
                    2,
                    format!("{e}: {}\n", String::from_utf8_lossy(target)).as_bytes(),
                )?;
            }
            Ok(ro) if has(b'v') => line(&[
                target,
                if ro {
                    b" remounted read-only"
                } else {
                    b" unmounted"
                },
            ])?,
            _ => (),
        }
    }
    if failed {
        stream::exit(32)
    }
    Ok(())
}

pub fn handoff(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let sys = Sys::confine(Access::Env)?;
    match (name, args) {
        (_, [b"--help"]) => write_fd(
            1,
            b"pivot_root NEW_ROOT PUT_OLD\nswitch_root NEW_ROOT INIT [ARG...]\n",
        ),
        (b"pivot_root", [new, old]) => sys.pivot_root(new, old),
        (b"switch_root", [new, init, ..]) => {
            rustbox_sys::bootroot::enter(new, Some(init), false)?;
            Err(format!(
                "switch_root: exec errno {}",
                sys.execvp(init, &args[1..])
            ))
        }
        _ => Err("expected a new root and an init or old-root path".into()),
    }
}
