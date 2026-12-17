// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use rustbox_sys::workers;
fn threads(b: &[u8]) -> Result<usize> {
    match core::str::from_utf8(b).ok().and_then(|s| s.parse::<usize>().ok()) {
        Some(0) => Ok(workers::available().min(4)),
        Some(n @ 1..=8) => Ok(n),
        _ => Err("expected 0 to 8 worker threads".into()),
    }
}
type Frame = (F, codec::Options, Vec<u8>);
fn encode_frame((fmt, opts, data): Frame) -> Result<Vec<u8>> {
    let mut packed = Vec::with_capacity((data.len() / 2).max(256));
    codec::encode(
        fmt,
        &opts,
        &mut |b| {
            packed.extend_from_slice(b);
            Ok(())
        },
        &mut |sink| sink(&data),
    )?;
    Ok(packed)
}

// Independent complete frames permit deterministic, ordered publication.
fn parallel(fmt: F, opts: &codec::Options, count: usize, read: &mut Source, write: &mut Sink) -> Result {
    let mut first = true;
    loop {
        let mut batch = Vec::new();
        let mut last = false;
        for _ in 0..count {
            let mut chunk = vec![0; 1 << 20];
            let mut pos = 0;
            while pos < chunk.len() {
                let n = read(&mut chunk[pos..])?;
                if n == 0 {
                    last = true;
                    break;
                }
                pos += n;
            }
            if pos == 0 && !first {
                break;
            }
            first = false;
            chunk.truncate(pos);
            batch.push((fmt, opts.clone(), chunk));
            if last {
                break;
            }
        }
        for frame in
            workers::map(batch, encode_frame).map_err(|e| format!("compression worker: {}", err(e)))?
        {
            write(&frame?)?;
        }
        if last {
            return Ok(());
        }
    }
}

fn destination(path: &[u8], fmt: F, suffix: &[u8], decode: bool) -> Result<Vec<u8>> {
    if decode {
        for (tail, result) in [
            (b".tgz".as_slice(), b".tar".as_slice()),
            (b".tbz2", b".tar"),
            (b".tbz", b".tar"),
            (b".txz", b".tar"),
            (b".tzst", b".tar"),
        ] {
            if let Some(stem) = path.strip_suffix(tail)
                && !stem.is_empty()
                && !stem.ends_with(b"/")
                && codec::by_name(path) == fmt
            {
                return Ok([stem, result].concat());
            }
        }
        path.strip_suffix(suffix)
            .filter(|s| !s.is_empty() && !s.ends_with(b"/"))
            .map(|s| s.to_vec())
            .ok_or("unknown compressed suffix".into())
    } else if path.ends_with(suffix) {
        Err("already has compressed suffix".into())
    } else {
        Ok([path, suffix].concat())
    }
}

pub(super) fn run(cmd: &[u8], args: &[&[u8]]) -> Result {
    let (mut fmt, suffix): (F, &[u8]) = match cmd {
        b"gzip" | b"gunzip" | b"zcat" => (F::Gzip, b".gz"),
        b"xz" | b"unxz" | b"xzcat" => (F::Xz, b".xz"),
        b"bzip2" | b"bunzip2" | b"bzcat" => (F::Bzip2, b".bz2"),
        b"zstd" | b"unzstd" | b"zstdcat" => (F::Zstd, b".zst"),
        b"lz4" | b"lz4c" | b"unlz4" | b"lz4cat" => (F::Lz4, b".lz4"),
        _ => return Err("unknown compression applet".into()),
    };
    let mut decode =
        matches!(cmd, b"gunzip" | b"unxz" | b"bunzip2" | b"unzstd" | b"unlz4") || cmd.ends_with(b"cat");
    let mut stdout = cmd.ends_with(b"cat");
    let mut list = false;
    let mut multi = cmd == b"lz4cat";
    let mut keep = matches!(fmt, F::Zstd | F::Lz4);
    let (mut test, mut force, mut level, mut out, mut files) = (false, false, None, None, Vec::new());
    let mut opts = codec::Options::default();
    let mut dictionary = None;
    let mut count = 1;
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            b"--" => {
                files.extend(it);
                break;
            }
            b"--help" => return write_fd(1, b"Usage: COMMAND [-dctkf] [-LEVEL] [-T N] [-o OUTPUT] [FILE...]\ngzip: -l, --list\nxz: --x86 | --arm64, --lzma2=dict=SIZE\nzstd: -D DICT, --[no-]check\n"),
            b"--version" | b"-V" => return version(cmd),
            b"--stdout" | b"--to-stdout" => stdout = true,
            b"--decompress" | b"--uncompress" => decode = true,
            b"--compress" => decode = false,
            b"--test" => test = true,
            b"--list" if fmt == F::Gzip => list = true,
            b"--force" => force = true,
            b"--keep" => keep = true,
            b"--rm" => keep = false,
            b"--quiet" => (),
            b"--no-name" if fmt == F::Gzip => (),
            b"--fast" => level = Some(1),
            b"--best" => level = Some(9),
            b"--favor-decSpeed" if matches!(fmt, F::Lz4 | F::Legacy) => opts.favor_decode = true,
            b"--multiple" if matches!(fmt, F::Lz4 | F::Legacy) => multi = true,
            b"--legacy" if fmt == F::Lz4 => fmt = F::Legacy,
            b"--ultra" if fmt == F::Zstd => (),
            b"-T"|b"--threads"=>count=threads(it.next().ok_or("missing thread count")?)?,
            _ if a.starts_with(b"--threads=")=>count=threads(&a[10..])?,
            b"--single-thread"=>count=1,
            b"--x86"|b"--arm64" if fmt==F::Xz=>{
                if opts.branch.is_some(){return Err("multiple XZ branch filters".into())}
                opts.branch=Some(if a==b"--x86"{codec::Branch::X86}else{codec::Branch::Arm64});
            }
            b"--check"|b"--no-check" if fmt==F::Zstd=>opts.checksum=a==b"--check",
            b"-D"|b"--dict" if fmt==F::Zstd=>dictionary=Some(it.next().ok_or("missing dictionary path")?),
            _ if fmt==F::Zstd && a.starts_with(b"--dict=")=>dictionary=Some(&a[7..]),
            b"--check=crc32" if fmt == F::Xz => (),
            b"-o" | b"--output" => out = Some(it.next().ok_or("missing output path")?),
            _ if fmt == F::Xz && a.starts_with(b"--lzma2=dict=") => {
                let arg = &a[b"--lzma2=dict=".len()..];
                let (v, scale) = if let Some(v) = arg.strip_suffix(b"MiB") {
                    (v, 1 << 20)
                } else if let Some(v) = arg.strip_suffix(b"KiB") {
                    (v, 1024)
                } else {
                    (arg, 1)
                };
                opts.xz_dict = core::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .and_then(|n| n.checked_mul(scale))
                    .filter(|n| (4096..=64 << 20).contains(n))
                    .ok_or("invalid dictionary size")?;
            }
            _ if a.starts_with(b"-") && a.len() > 1 => {
                let mut s = &a[1..];
                while let Some((&c, rest)) = s.split_first() {
                    match c {
                        b'T'=>{
                            let n=rest.iter().take_while(|x|x.is_ascii_digit()).count();
                            count=threads(&rest[..n])?;
                            s=&rest[n..];continue
                        }
                        b'd' => decode = true,
                        b'z' => decode = false,
                        b'c' => stdout = true,
                        b't' => test = true,
                        b'f' => force = true,
                        b'k' => keep = true,
                        b'q' => (),
                        b'n' if fmt == F::Gzip => (),
                        b'm' if matches!(fmt, F::Lz4 | F::Legacy) => multi = true,
                        b'l' if fmt == F::Lz4 => fmt = F::Legacy,
                        b'l' if fmt == F::Gzip => list = true,
                        b'0'..=b'9' => {
                            let n = s.iter().take_while(|b| b.is_ascii_digit()).count();
                            level = Some(
                                core::str::from_utf8(&s[..n])
                                    .unwrap()
                                    .parse::<u8>()
                                    .map_err(|_| "invalid level")?,
                            );
                            s = &s[n..];
                            continue;
                        }
                        _ => return Err(label(a, "unsupported option")),
                    }
                    s = rest
                }
            }
            _ => files.push(a),
        }
    }
    test |= list;
    if test {
        decode = true;
        stdout = true;
    }
    if let Some(l) = level
        && match fmt {
            F::Zstd => l > 22,
            F::Lz4 | F::Legacy => l > 12,
            F::Xz => l > 9,
            _ => !(1..=9).contains(&l),
        }
    {
        return Err("invalid compression level".into());
    }
    if matches!(fmt, F::Lz4 | F::Legacy) {
        // Never reinterpret a second compressed input as a forced output.
        // An explicit -o still permits an arbitrary destination.
        multi |= test || (decode && files.len() > 1 && files.iter().all(|p| p.ends_with(suffix)));
        if files.len() == 2 && out.is_none() && !multi && (!stdout || files[1] == b"stdout") {
            out = files.pop()
        }
        if files.first() == Some(&b"stdin".as_slice()) {
            files[0] = b"-"
        }
        if out == Some(b"stdout") {
            out = Some(b"-")
        }
    }
    if files.is_empty() {
        files.push(b"-")
    }
    if out.is_some() && ((stdout && out != Some(b"-")) || files.len() != 1) {
        return Err("conflicting output operands".into());
    }
    if decode && opts.branch.is_some() {
        return Err("XZ decoder reads filters from the header".into());
    }
    if fmt == F::Legacy && count > 1 {
        return Err("legacy LZ4 requires a single stream".into());
    }
    if decode {
        count = 1
    }
    opts.level = level;
    let item = limit(b"RUSTBOX_MAX_ITEM_BYTES")?;
    let ratio = limit(b"RUSTBOX_MAX_EXPANSION_RATIO")?;
    if ratio == 0 {
        return Err("invalid expansion ratio".into());
    }
    let mut sys = Sys::confine(Access::NamedInputs)?;
    let mut fs = Files::new(&mut sys, if count > 1 { Job::Compress } else { Job::Install })?;
    let mut jobs = vec![];
    let mut outputs = vec![];
    let mut warning = false;
    for &p in &files {
        let dst = if let Some(name) = out {
            name.to_vec()
        } else if stdout || p == b"-" {
            b"-".to_vec()
        } else {
            match destination(p, fmt, suffix, decode) {
                Err(_) if decode && fmt == F::Gzip => {
                    write_fd(2, format!("gzip: {}: unknown suffix -- ignored\n", String::from_utf8_lossy(p)).as_bytes())?;
                    warning = true;
                    continue;
                }
                result => result?,
            }
        };
        let remove = !keep && dst != b"-" && p != b"-";
        if dst != b"-" {
            outputs.push(dst.clone());
        }
        if remove {
            outputs.push(p.to_vec());
        }
        jobs.push((p, dst, remove));
    }
    let mut src = files.iter().copied().filter(|&s| s != b"-").collect::<Vec<_>>();
    if let Some(path) = dictionary {
        if path == b"-" || path.is_empty() {
            return Err("dictionary must be a named file".into());
        }
        src.push(path);
    }
    fs.prepare(&src, &outputs, b"", false, None)?;
    if jobs.len() > 1 && !stdout {
        let inputs: alloc::collections::BTreeSet<_> = src.iter()
            .map(|p| fs.stat(p, true).map(|st| ident(&st)).map_err(err))
            .collect::<Result<_>>()?;
        // Distinct suffixes such as .tgz and .tar.gz can produce the same name.
        let mut targets = alloc::collections::BTreeSet::new();
        for (_, dst, _) in &jobs {
            if dst == b"-" { continue; }
            if !targets.insert(fs.output_key(dst).map_err(err)?) {
                return Err(label(dst, "multiple inputs for one output"));
            }
            if fs.stat(dst, false).is_ok_and(|st| inputs.contains(&ident(&st))) {
                return Err(label(dst, "output would replace another input"));
            }
        }
    }
    if let Some(path) = dictionary {
        input(&fs, path, |read, st| {
            if st.st_mode & libc::S_IFMT != libc::S_IFREG || !(1..=8 << 20).contains(&st.st_size) {
                return Err("expected a 1 byte to 8 MiB dictionary".into());
            }
            if outputs
                .iter()
                .any(|p| fs.stat(p, false).is_ok_and(|s| ident(&s) == ident(st)))
            {
                return Err("refusing to replace dictionary".into());
            }
            let mut bytes = vec![0; st.st_size as usize];
            exact(read, &mut bytes)?;
            opts.set_dictionary(bytes)
        })?;
    }
    for (path, dst, remove) in jobs {
        input(&fs, path, |read, st| {
            if dst == b"-" && !test && !decode && !force && fs.is_tty(1) {
                return Err("refusing binary output to terminal".into());
            }
            if remove
                && (st.st_nlink != 1
                    || fs.stat(path, false).map_err(err)?.st_mode & libc::S_IFMT != libc::S_IFREG)
            {
                return Err("will not remove a link".into());
            }
            let dest = if dst == b"-" {
                fs.fstat_fd(1)
            } else {
                fs.stat(&dst, false)
            };
            if st.st_mode & libc::S_IFMT == libc::S_IFREG && dest.is_ok_and(|d| ident(&d) == ident(st)) {
                return Err("input and output are the same file".into());
            }
            let mode = if path == b"-" {
                0o666 & !fs.get_umask()
            } else {
                st.st_mode & 0o777
            };
            output(
                &fs,
                &dst,
                force,
                mode,
                (path != b"-").then_some(st.st_mtime),
                |fd, _| {
                    let mut write = |b: &[u8]| if test { Ok(()) } else { write_fd(fd, b) };
                    if decode {
                        let expect = (cmd != b"zstdcat").then_some(fmt);
                        let display = cmd.ends_with(b"cat");
                        if !display && !list && ratio == u64::MAX && item == u64::MAX {
                            codec::decode(expect, &opts, read, &mut |src| copy(src, &mut write, None))
                        } else {
                            let (packed, total) = decode_limited(expect, &opts, read, &mut write,
                                (item, ratio), fd == 1 && !test, display)?;
                            if list {
                                let name = if path == b"-" { b"stdout" } else { path.strip_suffix(suffix).unwrap_or(path) };
                                write_fd(1, format!("compressed uncompressed uncompressed_name\n{packed} {total} ").as_bytes())?;
                                write_fd(1, name)?;
                                write_fd(1, b"\n")?;
                            }
                            Ok(())
                        }
                    } else if count > 1 {
                        parallel(fmt, &opts, count, read, &mut write)
                    } else {
                        codec::encode(fmt, &opts, &mut write, &mut |sink| copy(read, sink, None))
                    }?;
                    if remove { fs.fsync_fd(fd, false).map_err(err)?; }
                    Ok(())
                },
            )?;
            if remove {
                fs.sync_parent(&dst).map_err(err)?;
                let now = fs.stat(path, false).map_err(err)?;
                if ident(&now) != ident(st) || now.st_ctime != st.st_ctime || now.st_ctime_nsec != st.st_ctime_nsec {
                    return Err("input changed".into());
                }
                retire(&fs, path, st)?;
            }
            Ok(())
        })
        .map_err(|e| label(path, e))?
    }
    if warning { rustbox_sys::stream::exit(2); }
    Ok(())
}

fn decode_limited(fmt: Option<F>, opts: &codec::Options, read: &mut Source, write: &mut Sink,
                  (item, ratio): (u64, u64), hold: bool, display: bool) -> Result<(u64, u64)> {
    const SLACK: u64 = 1 << 20;
    let packed = core::cell::Cell::new(0u64);
    let mut total = 0u64;
    let mut prefix = Vec::new();
    let mut counted = |b: &mut [u8]| {
        let n = read(b)?;
        packed.set(packed.get().saturating_add(n as u64));
        Ok(n)
    };
    codec::decode_with(fmt, opts, &mut counted, &mut |kind, src| {
        // Legacy LZ4 kernel blocks can legitimately expand up to 255x.
        let guarded = display && kind != F::Legacy;
        copy(src, &mut |b| {
            total = total.checked_add(b.len() as u64).ok_or(ITEM_LIMIT)?;
            if total > item {
                return Err(ITEM_LIMIT.into());
            }
            let cap = if guarded && total > SLACK { ratio.min(100) } else { ratio };
            if total > packed.get().saturating_mul(cap) {
                return Err("expansion ratio limit exceeded".into());
            }
            // Hold a bounded stdout prefix through the first window after slack.
            if hold && total <= 2 * SLACK {
                prefix.extend_from_slice(b);
                return Ok(());
            }
            if !prefix.is_empty() {
                write(&prefix)?;
                prefix = Vec::new();
            }
            write(b)
        }, None)
    })?;
    write(&prefix)?;
    Ok((packed.get(), total))
}

// Claim the name before checking identity. A writer may recreate path at
// any time. As with output staging, the acquired sibling must stay private.
fn retire(fs: &Files, path: &[u8], st: &FileStat) -> Result {
    for i in 1..=256 {
        let held = [path, format!(".~{i}~").as_bytes()].concat();
        match fs.rename_noreplace(path, &held, true) {
            Err(libc::EEXIST) => continue,
            Err(e) => return Err(err(e)),
            Ok(()) => {}
        }
        let failure = match fs.stat(&held, false) {
            // Rename changes ctime. Size and mtime still describe the captured data.
            Ok(s) if ident(&s) == ident(st) && s.st_nlink == 1 && s.st_size == st.st_size
                && s.st_mtime == st.st_mtime && s.st_mtime_nsec == st.st_mtime_nsec => match fs.unlink(&held) {
                Ok(()) => return Ok(()),
                Err(e) => err(e),
            },
            Ok(_) => "input changed".into(),
            Err(e) => err(e),
        };
        if let Err(e) = fs.rename_noreplace(&held, path, true) {
            return Err(label(&held, format!("{failure}, restore failed (Linux errno {e}), check this path")));
        }
        return Err(failure);
    }
    Err("no unused input staging name".into())
}
