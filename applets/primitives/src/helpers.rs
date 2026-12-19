// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{format, string::String};
use core::time::Duration;
use rustbox_sys::primitives::{Access, Lock, LockMode, LockOutcome, Sys};

pub fn which(args: &[&[u8]]) -> Result<(), String> {
    let opt = options(args, &[(b'a', b"all"), (b's', b"silent")], true, &[])?;
    if opt.info(b"which [-as] COMMAND...\n")? {
        return Ok(());
    }
    let sys = Sys::confine(Access::Predicate)?;
    let path = sys
        .env_var(b"PATH")
        .unwrap_or_else(|| b"/usr/bin:/bin".to_vec());
    let mut missing = opt.operands.is_empty();
    for name in opt.operands {
        let mut found = false;
        for candidate in Sys::candidates(name, &path) {
            if !sys.executable(&candidate) {
                continue;
            }
            found = true;
            if opt.flags.contains(&b's') {
                break;
            }
            if candidate == name && !name.contains(&b'/') {
                write_fd(1, b"./")?;
            }
            write_fd(1, &candidate)?;
            write_fd(1, b"\n")?;
            if !opt.flags.contains(&b'a') {
                break;
            }
        }
        missing |= !found;
    }
    if missing {
        stream::exit(1)
    }
    Ok(())
}

fn fail(code: i32, message: &str) -> ! {
    let _ = write_fd(2, format!("flock: {message}\n").as_bytes());
    stream::exit(code)
}

fn number<T: core::str::FromStr>(bytes: &[u8]) -> T {
    core::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| fail(64, "invalid numeric argument"))
}

pub fn flock(args: &[&[u8]]) -> Result<(), String> {
    let opt = options(
        args,
        &[
            (b's', b"shared"),
            (b'x', b"exclusive"),
            (b'e', b""),
            (b'u', b"unlock"),
            (b'n', b"nonblock"),
            (b'n', b"nb"),
            (b'w', b"timeout"),
            (b'E', b"conflict-exit-code"),
            (b'o', b"close"),
            (b'F', b"no-fork"),
            (128, b"fcntl"),
            (129, b"start"),
            (130, b"length"),
            (131, b"verbose"),
            (b'h', b""),
            (b'V', b""),
        ],
        true,
        &[b'w', b'E', 129, 130],
    )
    .unwrap_or_else(|e| fail(64, &e));
    let has = |key| opt.flags.contains(&key);
    if has(b'h') || has(b'?') {
        return write_fd(1, b"flock [-sxuenFo] [-w SECONDS] [-E CODE] [--fcntl] [--start BYTE] [--length BYTES] FD | FILE COMMAND... | FILE -c STRING\n");
    }
    if has(b'V') || has(254) {
        return write_fd(1, b"flock (Rustbox) 0.1.0\n");
    }
    if has(b'F') && has(b'o') {
        fail(64, "--close conflicts with --no-fork");
    }
    let Some((&target, command)) = opt.operands.split_first() else {
        fail(64, "missing operand")
    };
    let mut mode = LockMode::Exclusive;
    for flag in &opt.flags {
        match flag {
            b's' => mode = LockMode::Shared,
            b'x' | b'e' => mode = LockMode::Exclusive,
            b'u' => mode = LockMode::Unlock,
            _ => (),
        }
    }
    let (mut timeout, mut conflict, mut start, mut len) = (None, 1u8, 0, 0);
    for (key, raw) in opt.values {
        match key {
            b'w' => {
                if !raw.iter().all(|b| b.is_ascii_digit() || *b == b'.') {
                    fail(64, "invalid timeout");
                }
                let (s, ns) = rustbox_core::sleep::parse_sleep_duration(raw)
                    .unwrap_or_else(|| fail(64, "invalid timeout"));
                timeout = Some(Duration::new(s, ns));
            }
            b'E' => conflict = number(raw),
            129 => start = number(raw),
            130 => len = number(raw),
            _ => unreachable!(),
        }
    }
    if start < 0 || len < 0 {
        fail(64, "negative lock range");
    }
    let range = (has(128) || has(129) || has(130)).then_some((start, len));
    if has(b'n') {
        timeout = Some(Duration::ZERO);
    }
    let sys = Sys::confine(Access::Env)?;
    let shell;
    let command = match command {
        [b"-c" | b"--command", script] => {
            shell = sys
                .env_var(b"SHELL")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| b"/bin/sh".to_vec());
            &[shell.as_slice(), b"-c", *script][..]
        }
        [b"-c" | b"--command", ..] => fail(64, "-c requires one argument"),
        _ => command,
    };
    let lock = if command.is_empty() {
        Lock::inherited(number(target))
    } else {
        Lock::open(
            target,
            range.is_some() && mode == LockMode::Exclusive,
            has(b'o'),
        )
        .unwrap_or_else(|e| fail(66, &format!("cannot open lock file (Linux errno {e})")))
    };
    let verbose = has(131);
    let LockOutcome::Acquired(elapsed) = lock
        .acquire(mode, range, timeout, verbose)
        .unwrap_or_else(|e| fail(65, &format!("lock failed (Linux errno {e})")))
    else {
        if verbose {
            write_fd(1, b"flock: lock unavailable\n")?;
        }
        stream::exit(conflict.into())
    };
    if verbose {
        let message = match elapsed {
            Some(t) => format!(
                "flock: getting lock took {}.{:06} seconds\n",
                t.as_secs(),
                t.subsec_micros()
            ),
            None => String::from("flock: elapsed time unavailable\n"),
        };
        write_fd(1, message.as_bytes())?;
    }
    if command.is_empty() {
        return Ok(());
    }
    let result = if has(b'F') {
        Err(sys.execvp(command[0], command))
    } else {
        sys.run_command(command)
    };
    // The command has returned or failed to start. Its stderr reader
    // may need this lock before it can drain a diagnostic.
    drop(lock);
    stream::exit(
        result.unwrap_or_else(|e| fail(69, &format!("cannot run command (Linux errno {e})"))),
    )
}

// Resolve transitive dependencies, cache entries and $ORIGIN using the native
// loader. Never execute the operand or an arbitrary PT_INTERP string.
fn loader(data: &[u8]) -> Result<Option<&'static [u8]>, &'static str> {
    use elf::{abi::*, endian::EndianParse, file::Class};
    #[cfg(target_arch = "aarch64")]
    let (machine, glibc, musl): (_, &[u8], &[u8]) = (
        EM_AARCH64,
        b"/lib/ld-linux-aarch64.so.1",
        b"/lib/ld-musl-aarch64.so.1",
    );
    #[cfg(target_arch = "x86_64")]
    let (machine, glibc, musl): (_, &[u8], &[u8]) = (
        EM_X86_64,
        b"/lib64/ld-linux-x86-64.so.2",
        b"/lib/ld-musl-x86_64.so.1",
    );
    let invalid = "not a native dynamic executable";
    let file = elf_core::read_elf(data).map_err(|_| invalid)?;
    let h = &file.ehdr;
    if h.e_machine != machine
        || h.class != Class::ELF64
        || !h.endianness.is_little()
        || !matches!(h.e_type, ET_DYN | ET_EXEC)
    {
        return Err(invalid);
    }
    let mut interp = None;
    let mut dynamic = false;
    for ph in file.segments().ok_or(invalid)? {
        if ph.p_type == PT_INTERP {
            if interp.is_some() {
                return Err(invalid);
            }
            interp = Some(
                file.segment_data(&ph)
                    .map_err(|_| invalid)?
                    .strip_suffix(&[0])
                    .ok_or(invalid)?,
            );
        }
        dynamic |= ph.p_type == PT_DYNAMIC;
    }
    if !dynamic {
        return Err(invalid);
    }
    let table = file.dynamic().map_err(|_| invalid)?.ok_or(invalid)?;
    if !table
        .iter()
        .take_while(|d| d.d_tag != DT_NULL)
        .any(|d| d.d_tag == DT_NEEDED)
    {
        return Ok(None);
    }
    match interp {
        Some(path) if path == musl => Ok(Some(musl)),
        Some(path) if path != glibc => Err("unsupported interpreter"),
        _ => Ok(Some(glibc)),
    }
}

pub fn ldd(args: &[&[u8]]) -> Result<(), String> {
    let opt = options(args, &[], false, &[])?;
    if opt.info(b"ldd [--] FILE...\n")? {
        return Ok(());
    }
    if opt.operands.is_empty() {
        return Err("ldd: missing file".into());
    }
    let sys = Sys::confine(Access::Env)?;
    let mut failed = false;
    for &name in &opt.operands {
        if opt.operands.len() > 1 {
            write_fd(1, name)?;
            write_fd(1, b":\n")?;
        }
        let parsed = sys
            .include_reader(name)
            .and_then(rustbox_sys::primitives::read_contents)
            .map_err(|_| "cannot read input")
            .and_then(|bytes| loader(&bytes));
        match parsed {
            Ok(None) => write_fd(1, b"\tstatically linked\n")?,
            Ok(Some(ld)) => {
                let prefixed;
                let file = if !name.contains(&b'/') || name.starts_with(b"-") {
                    prefixed = [b"./".as_slice(), name].concat();
                    &prefixed
                } else {
                    name
                };
                // The loader can exit successfully after a failed stdout write.
                match sys.command_output(&[ld, b"--list", file], false) {
                    Ok((status, output)) => {
                        write_fd(1, &output)?;
                        failed |= status != 0;
                    }
                    Err(e) => {
                        write_fd(
                            2,
                            format!("ldd: cannot invoke system loader (Linux errno {e})\n")
                                .as_bytes(),
                        )?;
                        failed = true;
                    }
                }
            }
            Err(reason) => {
                write_fd(2, b"ldd: ")?;
                write_fd(2, name)?;
                write_fd(2, format!(": {reason}\n").as_bytes())?;
                failed = true;
            }
        }
    }
    if failed {
        stream::exit(1)
    }
    Ok(())
}

pub fn watch(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'n', b"interval"),
            (b'x', b"exec"),
            (b't', b"no-title"),
            (b'g', b"chgexit"),
            (b'q', b"equexit"),
            (b'e', b"errexit"),
        ],
        true,
        b"nq",
    )?;
    if p.info(b"watch [-xtge] [-n SECONDS] [-q CYCLES] COMMAND...\n")? {
        return Ok(());
    }
    let has = |key| p.flags.contains(&key);
    let value = |key| p.values.iter().rev().find(|v| v.0 == key).map(|v| v.1);
    if p.operands.is_empty() || has(b'g') && has(b'q') {
        return Err("expected command and one exit condition".into());
    }
    let (s, ns) = rustbox_core::sleep::parse_sleep_duration(value(b'n').unwrap_or(b"2"))
        .ok_or("invalid interval")?;
    let delay = Duration::new(s, ns).clamp(Duration::from_millis(100), Duration::from_secs(86400));
    let cycles = match value(b'q') {
        Some(v) => core::str::from_utf8(v)
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|n| *n > 0)
            .ok_or("invalid cycle count")?,
        None => 0,
    };
    let sys = Sys::confine(Access::Env)?;
    let title = p.operands.join(&b' ');
    let shell = [b"/bin/sh".as_slice(), b"-c", &title];
    let command = if has(b'x') { &p.operands[..] } else { &shell };
    let mut last = None;
    let mut same = 0u32;
    loop {
        let (status, mut frame) = sys
            .command_output(command, true)
            .map_err(|e| format!("watch command: Linux errno {e}"))?;
        if sys.is_tty(1) {
            write_fd(1, b"\x1b[H\x1b[2J")?;
        }
        let clean = |bytes: &mut [u8]| {
            for b in bytes {
                if b.is_ascii_control() && !matches!(*b, b'\n' | b'\t') {
                    *b = b'?'
                }
            }
        };
        if !has(b't') {
            let mut header =
                format!("Every {}.{:03}s: ", delay.as_secs(), delay.subsec_millis()).into_bytes();
            header.extend(&title);
            clean(&mut header);
            header.extend(b"\n\n");
            write_fd(1, &header)?;
        }
        clean(&mut frame);
        write_fd(1, &frame)?;
        if status != 0 && has(b'e') {
            stream::exit(if status > 255 {
                128 + (status >> 8)
            } else {
                status
            })
        }
        if let Some(prev) = &last {
            if &frame == prev {
                same = same.saturating_add(1)
            } else if has(b'g') {
                return Ok(());
            } else {
                same = 0
            }
            if cycles > 0 && same >= cycles {
                return Ok(());
            }
        }
        if cycles > 0 || has(b'g') {
            last = Some(frame)
        }
        sys.nanosleep(delay.as_secs(), delay.subsec_nanos())
            .map_err(|_| "cannot sleep")?;
    }
}
