// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
mod zip;
use alloc::collections::{BTreeMap, BTreeSet};
use rustbox_cpio as cpio;
use rustbox_primitive_core::fnmatch_glob::fnmatch_noflags;
use rustbox_tar as tar;

struct Opt<'a> {
    cpio: bool,
    zip: bool,
    image: bool,
    console: bool,
    op: u8,
    file: &'a [u8],
    root: &'a [u8],
    names: Vec<&'a [u8]>,
    fmt: tar::Format,
    compression: Option<F>,
    strip: usize,
    verbose: bool,
    null: bool,
    stdout: bool,
    keep: bool,
    reproducible: bool,
    recursive: bool,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<i64>,
    preserve_time: bool,
    permissions: bool,
}
fn number(b: &[u8]) -> Result<u32> {
    core::str::from_utf8(b)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or("expected unsigned integer".into())
}

pub(super) fn run(cmd: &[u8], args: &[&[u8]]) -> Result {
    let cpio = match cmd {
        b"tar" | b"zip" | b"unzip" | b"zipinfo" => false,
        b"cpio" | b"mkinitramfs" | b"lsinitramfs" | b"unmkinitramfs" => true,
        _ => return Err("unknown archive applet".into()),
    };
    let mut opt = Opt {
        cpio,
        zip: matches!(cmd, b"zip" | b"unzip" | b"zipinfo"),
        op: 0,
        image: cmd == b"mkinitramfs",
        console: false,
        file: b"-",
        root: b".",
        names: vec![],
        fmt: tar::Format::Gnu,
        compression: None,
        strip: 0,
        verbose: false,
        null: false,
        stdout: false,
        keep: cpio,
        reproducible: false,
        recursive: !cpio,
        uid: None,
        gid: None,
        mtime: None,
        preserve_time: !cpio,
        permissions: false,
    };
    if opt.zip {
        return zip::run(cmd, args, opt);
    }
    if cmd.ends_with(b"initramfs") {
        return initramfs(cmd, args, opt);
    }
    let mut auto = false;
    let mut directory = None;
    let mut it = args.iter().copied();
    let mut first = true;
    while let Some(arg) = it.next() {
        let old = first && !cpio && !arg.starts_with(b"-");
        first = false;
        if arg == b"--" {
            opt.names.extend(it);
            break;
        }
        if arg == b"-" || (!arg.starts_with(b"-") && !old) {
            opt.names.push(arg);
            continue;
        }
        let key = arg.split(|&b| b == b'=').next().unwrap();
        let mut value = || {
            arg.get(key.len() + 1..)
                .or_else(|| it.next())
                .ok_or("missing option value")
        };
        let bytes: &[u8] = match key {
            b"--version" => return version(cmd),
            b"--help" => {
                return write_fd(
                    1,
                    if cpio {
                        b"Usage: cpio -o -H newc [-0] | -i [-dm] | -t [-F ARCHIVE] | -pdu DIR\n"
                    } else {
                        b"Usage: tar -c|-t|-x [-zjJavO] [-f ARCHIVE] [-C DIR] [NAME...]\n"
                    },
                );
            }
            b"--create" if !cpio => b"c",
            b"--extract" if !cpio => b"x",
            b"--copy-out" if cpio => b"o",
            b"--copy-in" if cpio => b"i",
            b"--pass-through" if cpio => b"p",
            b"--list" => b"t",
            b"--verbose" => b"v",
            b"--to-stdout" => b"O",
            b"--file" => {
                opt.file = value()?;
                continue;
            }
            b"--directory" if !cpio => {
                if directory.replace(value()?).is_some() {
                    return Err("only one -C is supported".into());
                }
                continue;
            }
            b"--null" if cpio => b"0",
            b"--quiet" if cpio => continue,
            b"--reproducible" if cpio => {
                opt.reproducible = true;
                continue;
            }
            b"--no-recursion" if !cpio => {
                opt.recursive = false;
                continue;
            }
            b"--gzip" => b"z",
            b"--bzip2" => b"j",
            b"--xz" => b"J",
            b"--auto-compress" => b"a",
            b"--zstd" => {
                opt.compression = Some(F::Zstd);
                continue;
            }
            b"--lz4" => {
                opt.compression = Some(F::Lz4);
                continue;
            }
            b"--keep-old-files" => b"k",
            b"--no-same-owner" | b"--no-absolute-filenames" | b"--numeric-owner" => continue,
            b"--same-permissions" if !cpio => b"p",
            b"--owner" if !cpio => {
                opt.uid = Some(number(value()?)?);
                continue;
            }
            b"--group" if !cpio => {
                opt.gid = Some(number(value()?)?);
                continue;
            }
            b"--owner" if cpio => {
                let v = value()?;
                let mut fields = v.splitn(2, |&b| b == b':');
                opt.uid = Some(number(fields.next().unwrap())?);
                opt.gid = fields.next().map(number).transpose()?;
                continue;
            }
            b"--mtime" if !cpio => {
                let t = value()?.strip_prefix(b"@").ok_or("expected @seconds")?;
                opt.mtime = Some(
                    core::str::from_utf8(t)
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .ok_or("invalid mtime")?,
                );
                continue;
            }
            b"--sort" if !cpio => {
                if value()? != b"name" {
                    return Err("expected --sort=name".into());
                }
                continue;
            }
            b"--strip-components" if !cpio => {
                opt.strip = number(value()?)? as usize;
                continue;
            }
            b"--format" => {
                opt.fmt = archive_format(value()?, cpio)?;
                continue;
            }
            _ if old => arg,
            _ => &arg[1..],
        };
        for (i, &c) in bytes.iter().enumerate() {
            match c {
                b'c' if !cpio => opt.action(b'c')?,
                b'x' if !cpio => opt.action(b'x')?,
                b'o' if cpio => opt.action(b'c')?,
                b'i' if cpio => opt.action(b'x')?,
                b't' => opt.action(b't')?,
                b'v' => opt.verbose = true,
                b'O' if !cpio || key == b"--to-stdout" => opt.stdout = true,
                b'k' => opt.keep = true,
                b'a' if !cpio => auto = true,
                b'0' if cpio => opt.null = true,
                b'p' if cpio => opt.action(b'p')?,
                b'p' => opt.permissions = true,
                b'm' if !cpio => opt.preserve_time = false,
                b'd' if cpio => (),
                b'm' if cpio => opt.preserve_time = true,
                b'u' if cpio => opt.keep = false,
                b'z' if !cpio => opt.compression = Some(F::Gzip),
                b'j' if !cpio => opt.compression = Some(F::Bzip2),
                b'J' if !cpio => opt.compression = Some(F::Xz),
                b'f' | b'C' if !cpio => {
                    let tail = &bytes[i + 1..];
                    let v = if old || tail.is_empty() {
                        it.next().ok_or("missing option value")?
                    } else {
                        tail
                    };
                    if c == b'f' {
                        opt.file = v
                    } else if directory.replace(v).is_some() {
                        return Err("only one -C is supported".into());
                    }
                    if !old {
                        break;
                    }
                }
                b'H' | b'F' | b'I' | b'O' | b'R' if cpio => {
                    let tail = &bytes[i + 1..];
                    let v = if tail.is_empty() {
                        it.next().ok_or("missing option value")?
                    } else {
                        tail
                    };
                    match c {
                        b'H' => opt.fmt = archive_format(v, true)?,
                        b'R' => {
                            let mut parts = v.splitn(2, |&x| x == b':');
                            let u = number(parts.next().unwrap())?;
                            opt.uid = Some(u);
                            opt.gid = parts.next().map(number).transpose()?
                        }
                        _ => opt.file = v,
                    }
                    break;
                }
                _ => return Err(label(arg, "unsupported option")),
            }
        }
    }
    if let Some(dir) = directory {
        opt.root = dir
    }
    if opt.op == 0 {
        return Err("specify create, extract or list".into());
    }
    if opt.op == b'p' {
        if opt.names.len() != 1 || opt.file != b"-" || opt.stdout {
            return Err("pass-through requires one destination directory".into());
        }
        opt.root = opt.names.pop().unwrap();
        return unpack(&opt);
    }
    if opt.op == b'c' {
        if opt.cpio != opt.names.is_empty() {
            return Err("tar needs file operands and cpio reads its file list from stdin".into());
        }
        if opt.stdout || opt.strip != 0 {
            return Err("invalid create options".into());
        }
        if auto {
            opt.compression = Some(codec::by_name(opt.file));
        }
        create(&opt)
    } else {
        unpack(&opt)
    }
}
fn archive_format(name: &[u8], cpio: bool) -> Result<tar::Format> {
    match (cpio, name) {
        (true, b"newc") | (false, b"gnu") => Ok(tar::Format::Gnu),
        (false, b"pax" | b"posix") => Ok(tar::Format::Pax),
        (false, b"ustar") => Ok(tar::Format::Ustar),
        _ => Err("unsupported archive format".into()),
    }
}
impl Opt<'_> {
    fn action(&mut self, op: u8) -> Result {
        if self.op != 0 && self.op != op {
            if self.cpio && matches!((self.op, op), (b't', b'x') | (b'x', b't')) {
                self.op = b't';
                return Ok(());
            }
            return Err("conflicting operations".into());
        }
        self.op = op;
        Ok(())
    }
    fn selected(&self, p: &[u8], found: &mut [bool]) -> bool {
        let mut selected = self.names.is_empty();
        for (&n, hit) in self.names.iter().zip(found) {
            let matches = if self.cpio || self.zip {
                fnmatch_noflags(n, p)
            } else {
                let n = n.strip_suffix(b"/").unwrap_or(n);
                n == p
                    || p.strip_prefix(n)
                        .is_some_and(|suffix| suffix.starts_with(b"/"))
            };
            if matches {
                *hit = true;
                selected = true
            }
        }
        selected
    }
}

struct FdBuf {
    fd: i32,
    buf: Vec<u8>,
}

impl FdBuf {
    fn new(fd: i32) -> Self {
        Self {
            fd,
            buf: Vec::with_capacity(32768),
        }
    }
    fn write(&mut self, bytes: &[u8]) -> Result {
        if self.buf.len() + bytes.len() > 32768 {
            self.flush()?;
        }
        if bytes.len() >= 32768 {
            return write_fd(self.fd, bytes);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
    fn flush(&mut self) -> Result {
        if !self.buf.is_empty() {
            write_fd(self.fd, &self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }
}

impl core::fmt::Write for FdBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.write(s.as_bytes()).map_err(|_| core::fmt::Error)
    }
}

fn show(fd: i32, path: &[u8]) -> Result {
    write_fd(fd, path)?;
    write_fd(fd, b"\n")
}
fn verbose_to(out: &mut FdBuf, e: &Entry) -> Result {
    use core::fmt::Write;
    let mut bits = *b"----------";
    bits[0] = match e.kind {
        Kind::Directory => b'd',
        Kind::Symlink => b'l',
        Kind::HardLink => b'h',
        Kind::Fifo => b'p',
        Kind::Char => b'c',
        Kind::Block => b'b',
        Kind::File => b'-',
    };
    for (i, &c) in b"rwxrwxrwx".iter().enumerate() {
        if e.mode & (256 >> i) != 0 {
            bits[i + 1] = c
        }
    }
    let (y, m, d, h, min, _) = rustbox_primitive_core::utmp::unix_to_ymd_hms_utc(e.mtime);
    out.write(&bits)?;
    let _ = write!(
        out,
        " {}/{} {:>9} {y:04}-{m:02}-{d:02} {h:02}:{min:02} ",
        e.uid, e.gid, e.size
    );
    out.write(&e.path)?;
    if !e.link.is_empty() {
        out.write(if e.kind == Kind::HardLink {
            b" link to "
        } else {
            b" -> "
        })?;
        out.write(&e.link)?;
    }
    out.write(b"\n")
}
// Build from an explicit staged root. Keep the host's kernel and hooks out of the image.
fn initramfs<'a>(cmd: &[u8], args: &[&'a [u8]], mut opt: Opt<'a>) -> Result {
    match (cmd, args) {
        (b"lsinitramfs", [file]) | (b"lsinitramfs", [b"-l", file]) => {
            opt.file = file;
            opt.op = b't';
            opt.verbose = args.len() == 2;
        }
        (b"unmkinitramfs", [file, dir]) => {
            opt.file = file;
            opt.root = dir;
            opt.op = b'x';
        }
        (b"mkinitramfs", _) => {
            opt.op = b'c';
            opt.reproducible = true;
            opt.uid = Some(0);
            opt.gid = Some(0);
            opt.compression = Some(F::Gzip);
            let mut it = args.iter().copied();
            let mut root = None;
            while let Some(arg) = it.next() {
                match arg {
                    b"-o" => opt.file = it.next().ok_or("missing image name")?,
                    b"--console" => opt.console = true,
                    b"-c" => {
                        opt.compression = Some(match it.next() {
                            Some(b"none") => F::Plain,
                            Some(b"gzip") => F::Gzip,
                            Some(b"xz") => F::Xz,
                            Some(b"zstd") => F::Zstd,
                            Some(b"lz4") => F::Legacy,
                            _ => return Err("unsupported initramfs compression".into()),
                        })
                    }
                    _ if arg.starts_with(b"-") || root.is_some() => {
                        return Err(label(arg, "unexpected argument"));
                    }
                    _ => root = Some(arg),
                }
            }
            opt.root = trim(root.ok_or("expected a staged root directory")?);
            return create(&opt);
        }
        _ => return Err("expected IMAGE for listing or IMAGE DIRECTORY for extraction".into()),
    }
    unpack(&opt)
}

fn tree(fs: &Files, root: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut todo = vec![Vec::new()];
    let mut names = Vec::new();
    let mut bytes = 0;
    while let Some(dir) = todo.pop() {
        let path = if dir.is_empty() {
            root.to_vec()
        } else {
            join(root, &dir)
        };
        for (leaf, _) in fs.read_dir(&path).map_err(|e| label(&path, err(e)))? {
            let n = join(&dir, &leaf);
            bytes += n.len();
            if names.len() >= 1_000_000 || bytes > 64 << 20 {
                return Err("image file list limit exceeded".into());
            }
            if fs.stat(&join(root, &n), false).map_err(err)?.st_mode & libc::S_IFMT == libc::S_IFDIR
            {
                todo.push(n.clone());
            }
            names.push(n);
        }
    }
    names.sort_unstable();
    Ok(names)
}

fn create(opt: &Opt) -> Result {
    let mut sys = Sys::confine(Access::NamedInputs)?;
    let mut fs = Files::new(&mut sys, Job::Install)?;
    let image = opt.image;
    let names = if image { vec![] } else { operands(&fs, opt)? };
    let roots: Vec<_> = names
        .iter()
        .filter(|_| !opt.cpio)
        .map(|n| join(opt.root, n))
        .collect();
    let src = if image {
        vec![opt.root]
    } else if opt.cpio {
        sources(&names)
    } else {
        roots.iter().map(Vec::as_slice).collect()
    };
    let dst = if opt.file == b"-" {
        vec![]
    } else {
        vec![opt.file.to_vec()]
    };
    fs.prepare(&src, &dst, b"", false, None)?;
    let names = if image { tree(&fs, opt.root)? } else { names };
    if opt.console
        && (!names.iter().any(|p| p == b"dev")
            || names.iter().any(|p| p == b"dev/console")
            || fs
                .stat(&join(opt.root, b"dev"), false)
                .map_err(err)?
                .st_mode
                & libc::S_IFMT
                != libc::S_IFDIR)
    {
        return Err("--console needs a dev directory without an existing console".into());
    }
    let old = if opt.file == b"-" {
        None
    } else {
        fs.stat(opt.file, false).ok().map(|st| ident(&st))
    };
    output(
        &fs,
        opt.file,
        !opt.zip,
        0o666 & !fs.get_umask(),
        None,
        |fd, _| {
            let out_id = ident(&fs.fstat_fd(fd).map_err(err)?);
            let mut fdbuf = FdBuf::new(fd);
            if opt.zip {
                let mut writer = zip::Writer::default();
                let mut out = |bytes: &[u8]| fdbuf.write(bytes);
                walk(&fs, opt, &names, Some(out_id), old, &mut |entry, read| {
                    writer.push(entry, read, &mut out, opt.compression)
                })?;
                writer.finish(&mut out)?;
                return fdbuf.flush();
            }
            let mut count = 0u64;
            codec::encode(
                opt.compression.unwrap_or(F::Plain),
                &codec::Options::default(),
                &mut |b| fdbuf.write(b),
                &mut |sink| {
                    let mut send = |b: &[u8]| {
                        count += b.len() as u64;
                        sink(b)
                    };
                    walk(&fs, opt, &names, Some(out_id), old, &mut |e, r| {
                        if opt.cpio {
                            cpio::write(&e, r, &mut send)
                        } else {
                            tar::write(opt.fmt, &e, r, &mut send)
                        }
                    })?;
                    if opt.cpio {
                        if opt.console {
                            let e = Entry {
                                path: b"dev/console".to_vec(),
                                kind: Kind::Char,
                                mode: 0o600,
                                uid: 0,
                                gid: 0,
                                mtime: 0,
                                size: 0,
                                link: vec![],
                                device: (0, 0),
                                ino: names.len() as u64 + 1,
                                links: 1,
                                rdev: (5, 1),
                            };
                            cpio::write(&e, &mut |_| Ok(0), &mut send)?;
                        }
                        cpio::finish(&mut send)?;
                    } else {
                        tar::finish(&mut send)?;
                    }
                    sink(&[0; 512][..pad(count, 512)])
                },
            )?;
            fdbuf.flush()
        },
    )
}
fn trim(name: &[u8]) -> &[u8] {
    let end = name
        .iter()
        .rposition(|&b| b != b'/')
        .map_or(name.len().min(1), |i| i + 1);
    &name[..end]
}

fn operands(fs: &Files, opt: &Opt) -> Result<Vec<Vec<u8>>> {
    if !opt.cpio {
        return Ok(opt.names.iter().map(|n| trim(n).to_vec()).collect());
    }
    let mut names = vec![];
    let mut bytes = 0usize;
    read_names(fs, if opt.null { 0 } else { b'\n' }, &mut |n| {
        bytes += n.len();
        if names.len() >= 1_000_000 || bytes > 64 << 20 {
            return Err("file list limit exceeded".into());
        }
        names.push(n.to_vec());
        Ok(())
    })?;
    Ok(names)
}

fn sources(names: &[Vec<u8>]) -> Vec<&[u8]> {
    let mut roots = BTreeSet::new();
    for name in names {
        let mut root = b".".as_slice();
        if name.starts_with(b"/") {
            root = name.as_slice();
            if name
                .iter()
                .enumerate()
                .any(|(i, &b)| b == b'/' && i > 0 && roots.contains(&name[..i]))
            {
                continue;
            }
        }
        roots.insert(root);
    }
    roots.into_iter().collect()
}

fn walk(
    fs: &Files,
    opt: &Opt,
    names: &[Vec<u8>],
    out_id: Option<(u64, u64)>,
    old: Option<(u64, u64)>,
    visit: &mut Visitor,
) -> Result {
    let mut links = BTreeMap::new();
    let mut seq = 0u64;
    // GNU newc readers need the payload on the last archived name.
    let base = if opt.cpio && !opt.image {
        b".".as_slice()
    } else {
        opt.root
    };
    let mut remaining = BTreeMap::new();
    if opt.cpio {
        for n in names {
            let st = fs
                .stat(&join(base, n), false)
                .map_err(|e| label(n, err(e)))?;
            if st.st_nlink > 1 && st.st_mode & libc::S_IFMT == libc::S_IFREG {
                remaining.entry(ident(&st)).or_insert((0u64, 0usize)).1 += 1;
            }
        }
    }
    for (index, name) in names.iter().enumerate() {
        let mut todo = vec![name.to_vec()];
        let mut top = true;
        while let Some(name) = todo.pop() {
            let operand = core::mem::take(&mut top);
            let p = join(base, &name);
            let st = fs.stat(&p, false).map_err(|e| label(&p, err(e)))?;
            let id = ident(&st);
            if Some(id) == out_id || Some(id) == old {
                if operand {
                    return Err("archive is also an input".into());
                }
                continue;
            }
            if !opt.cpio
                && operand
                && opt.names[index].ends_with(b"/")
                && !matches!(st.st_mode & libc::S_IFMT, libc::S_IFDIR | libc::S_IFLNK)
            {
                return Err(label(&name, "not a directory"));
            }
            let mut kind = match st.st_mode & libc::S_IFMT {
                libc::S_IFREG => Kind::File,
                libc::S_IFDIR => Kind::Directory,
                libc::S_IFLNK => Kind::Symlink,
                libc::S_IFIFO => Kind::Fifo,
                libc::S_IFCHR => Kind::Char,
                libc::S_IFBLK => Kind::Block,
                _ => return Err(label(&name, "unsupported file type")),
            };
            if kind == Kind::Directory && opt.recursive {
                let mut children = fs.read_dir(&p).map_err(err)?;
                children.sort_unstable();
                for (leaf, _) in children.into_iter().rev() {
                    todo.push([name.as_slice(), b"/", &leaf].concat());
                }
            }
            let mut path = name
                .iter()
                .skip_while(|&&b| b == b'/')
                .copied()
                .collect::<Vec<_>>();
            if path.is_empty() {
                path.push(b'.')
            }
            if path.split(|&b| b == b'/').any(|s| s == b"..") {
                return Err("parent component in archive path".into());
            }
            if !opt.cpio && kind == Kind::Directory && !path.ends_with(b"/") {
                path.push(b'/')
            }
            let mut link = if kind == Kind::Symlink {
                fs.readlink(&p).map_err(err)?
            } else {
                vec![]
            };
            let mut size = if kind == Kind::File {
                st.st_size as u64
            } else {
                0
            };
            seq += 1;
            let mut ino = seq;
            if !opt.zip && kind == Kind::File && st.st_nlink > 1 {
                if opt.cpio {
                    let (n, left) = remaining.get_mut(&id).ok_or("hardlink changed")?;
                    if *n == 0 {
                        *n = seq;
                    }
                    ino = *n;
                    *left = left.checked_sub(1).ok_or("hardlink changed")?;
                    if *left != 0 {
                        size = 0;
                    }
                } else if let Some((prev, n)) = links.get(&id) {
                    ino = *n;
                    size = 0;
                    kind = Kind::HardLink;
                    link = Vec::clone(prev)
                } else {
                    links.insert(id, (path.clone(), ino));
                }
            }
            if opt.verbose {
                show(2, &path)?
            }
            let (uid, gid) = (opt.uid.unwrap_or(st.st_uid), opt.gid.unwrap_or(st.st_gid));
            let e = Entry {
                path,
                kind,
                link,
                size,
                uid,
                gid,
                ino,
                mode: st.st_mode & 0o7777,
                device: (0, 0),
                mtime: if opt.reproducible {
                    0
                } else {
                    opt.mtime.unwrap_or(st.st_mtime)
                },
                links: u32::try_from(u128::from(st.st_nlink)).map_err(|_| "too many links")?,
                rdev: (libc::major(st.st_rdev), libc::minor(st.st_rdev)),
            };
            if e.size == 0 {
                visit(e, &mut |_| Ok(0))?
            } else {
                input(fs, if p == b"-" { b"./-" } else { &p }, |r, actual| {
                    if ident(actual) != id || actual.st_size != st.st_size {
                        return Err("input changed while archiving".into());
                    }
                    visit(e, r)
                })?
            }
        }
    }

    if remaining.values().any(|&(_, left)| left != 0) {
        return Err("hardlink changed".into());
    }
    Ok(())
}
fn read_names(fs: &Files, delim: u8, emit: &mut dyn FnMut(&[u8]) -> Result) -> Result {
    let mut name = vec![];
    input(fs, b"-", |read, _| {
        let mut buf = [0; 8192];
        loop {
            let n = read(&mut buf)?;
            if n == 0 {
                if !name.is_empty() {
                    emit(&name)?
                }
                return Ok(());
            }
            for &b in &buf[..n] {
                if b == delim {
                    if !name.is_empty() {
                        emit(&name)?;
                        name.clear()
                    }
                } else if name.len() >= 65535 || b == 0 {
                    return Err("invalid file list entry".into());
                } else {
                    name.push(b)
                }
            }
        }
    })
}

// Archive names are rooted at the pinned destination. The kernel handles
// each subsequent parent lookup without following symlinks.
fn member(path: &[u8], strip: usize) -> Result<Vec<u8>> {
    if path.starts_with(b"/") || path.contains(&0) {
        return Err("absolute or invalid archive path".into());
    }
    let mut clean = Vec::new();
    let mut left = strip;
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" => continue,
            b".." => return Err("parent component in archive path".into()),
            _ if left > 0 => left -= 1,
            b"." => continue,
            _ => {
                if !clean.is_empty() {
                    clean.push(b'/')
                }
                clean.extend_from_slice(part)
            }
        }
    }
    Ok(clean)
}
fn directory(fs: &Files, p: &[u8]) -> Result<bool> {
    match fs.mkdir(p, 0o700) {
        Ok(()) => Ok(true),
        Err(libc::EEXIST)
            if fs
                .stat(p, false)
                .is_ok_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFDIR) =>
        {
            Ok(false)
        }
        Err(e) => Err(label(p, err(e))),
    }
}

fn unpack(opt: &Opt) -> Result {
    let mut sys = Sys::confine(Access::NamedInputs)?;
    let pass = opt.op == b'p';
    let extract = pass || opt.op == b'x' && !opt.stdout;
    let mut fs = Files::new(&mut sys, if extract { Job::Extract } else { Job::Install })?;
    let names = if pass { operands(&fs, opt)? } else { vec![] };
    let mut src = sources(&names);
    if opt.file != b"-" {
        src.push(opt.file)
    }
    if extract {
        if fs.stat(opt.root, true).map_err(err)?.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err("expected extraction directory".into());
        }
        fs.prepare(&src, &[opt.root.to_vec()], b"", false, Some(opt.root))?;
    } else {
        fs.prepare(&src, &[], b"", false, None)?
    }
    // -p preserves recorded modes. Implicit parents have no recorded mode.
    let umask = fs.get_umask();
    let mask = if opt.permissions { 0 } else { umask };
    let mut dirs = BTreeMap::new();
    let mut symlinks = vec![];
    let mut hardlinks = vec![];
    let mut created = BTreeSet::new();
    type Pending = (Vec<u8>, u32, Option<i64>);
    type Groups = BTreeMap<((u32, u32), u64), (Option<Vec<u8>>, Vec<Pending>)>;
    type Links = Vec<(Vec<u8>, Vec<u8>)>;
    let mut groups = Groups::new();
    let mut found = vec![false; opt.names.len()];
    let mut entries = 0usize;
    let mut expanded = 0u64;
    let source_id = if pass {
        None
    } else if opt.file == b"-" {
        Some(ident(&fs.fstat_fd(0).map_err(err)?))
    } else {
        Some(ident(&fs.stat(opt.file, true).map_err(err)?))
    };
    // A later segment can reuse both the inode number and one of its names.
    // Publish all aliases before replacing any path in the next segment.
    let finish = |groups: &mut Groups,
                  hardlinks: &mut Links,
                  symlinks: &mut Links,
                  created: &mut BTreeSet<Vec<u8>>|
     -> Result {
        for (_, (mut first, mut paths)) in core::mem::take(groups) {
            if first.is_none()
                && let Some((p, m, t)) = paths.pop()
            {
                if fs
                    .stat(&p, false)
                    .is_ok_and(|s| Some(ident(&s)) == source_id)
                {
                    return Err("member would replace its archive".into());
                }
                publish(&fs, &p, !opt.keep, m, t, |_, _| Ok(()))?;
                created.insert(p.clone());
                first = Some(p);
            }
            if let Some(name) = first {
                for (p, _, _) in paths {
                    hardlinks.push((p, name.clone()))
                }
            }
        }
        for (dst, target) in hardlinks.drain(..) {
            if !created.contains(&target)
                || fs.stat(&target, false).map_err(err)?.st_mode & libc::S_IFMT != libc::S_IFREG
            {
                return Err(label(
                    &target,
                    "hard-link target is not an extracted regular file",
                ));
            }
            if let Ok(st) = fs.stat(&dst, false) {
                if Some(ident(&st)) == source_id {
                    return Err("link would replace its archive".into());
                }
                if !opt.keep && ident(&st) == ident(&fs.stat(&target, false).map_err(err)?) {
                    continue;
                }
            }
            stage(
                &fs,
                &dst,
                !opt.keep,
                |tmp| fs.linkat_follow(&target, tmp, false),
                |_, _| Ok(()),
            )?;
            created.insert(dst);
        }
        for (dst, target) in symlinks.drain(..) {
            if fs
                .stat(&dst, false)
                .is_ok_and(|s| Some(ident(&s)) == source_id)
            {
                return Err("link would replace its archive".into());
            }
            stage(
                &fs,
                &dst,
                !opt.keep,
                |tmp| fs.symlink(&target, tmp),
                |_, _| Ok(()),
            )?;
        }
        created.clear();
        Ok(())
    };
    let mut current = 0;
    let mut list_out = FdBuf::new(1);
    let item = limit(b"RUSTBOX_MAX_ITEM_BYTES")?;
    let mut visit = |segment: u64, e: Entry, data: &mut Source| {
        if segment != current {
            finish(&mut groups, &mut hardlinks, &mut symlinks, &mut created)?;
            current = segment;
        }
        entries += 1;
        if entries > 1_000_000 {
            return Err("archive entry limit exceeded".into());
        }
        if e.size > item {
            return Err(ITEM_LIMIT.into());
        }
        if opt.op == b't' && opt.verbose {
            verbose_to(&mut list_out, &e)?
        } else if opt.op == b't' {
            list_out.write(&e.path)?;
            list_out.write(b"\n")?
        } else if opt.verbose {
            show(2, &e.path)?
        }
        if opt.op == b't' {
            return Ok(());
        }
        if opt.stdout {
            return if e.kind == Kind::File {
                copy(data, &mut |b| write_fd(1, b), Some(e.size))
            } else {
                Ok(())
            };
        }
        if e.kind != Kind::Directory && (e.path.ends_with(b"/") || e.path.ends_with(b"/.")) {
            return Err(label(
                &e.path,
                "non-directory member has a directory suffix",
            ));
        }
        let rel = member(&e.path, opt.strip)?;
        if rel.is_empty() {
            if opt.strip == 0 && e.kind != Kind::Directory {
                return Err("empty member name".into());
            }
            return Ok(());
        }
        let dst = join(opt.root, &rel);
        for (i, _) in rel.iter().enumerate().filter(|(_, b)| **b == b'/') {
            // Pending directory metadata already records parents we created.
            // Each output still resolves its parent through the pinned root.
            let d = &dst[..dst.len() - rel.len() + i];
            if !dirs.contains_key(d) && directory(&fs, d)? {
                dirs.insert(d.to_vec(), (0o777 & !umask, None));
            }
        }
        let mode = e.mode & !mask & if opt.permissions { 0o7777 } else { 0o777 };
        let time = opt.preserve_time.then_some(e.mtime);
        match e.kind {
            Kind::Directory => {
                if directory(&fs, &dst)? || dirs.contains_key(&dst) || opt.permissions {
                    dirs.insert(dst, (mode, time));
                }
            }
            Kind::Symlink => {
                if e.link.is_empty() || e.link.contains(&0) {
                    return Err("invalid symlink".into());
                }
                symlinks.push((dst, e.link))
            }
            Kind::HardLink => {
                let target = member(&e.link, opt.strip)?;
                if target.is_empty() {
                    return Err("empty hard-link target".into());
                }
                hardlinks.push((dst, join(opt.root, &target)))
            }
            Kind::File => {
                if opt.cpio && e.links > 1 {
                    let group = groups.entry((e.device, e.ino)).or_default();
                    if e.size == 0 {
                        group.1.push((dst, mode, time));
                        return Ok(());
                    }
                    if group.0.replace(dst.clone()).is_some() {
                        return Err("conflicting cpio hard-link data".into());
                    }
                }
                expanded = expanded
                    .checked_add(e.size)
                    .filter(|&n| n <= 64 << 30)
                    .ok_or("extraction size limit exceeded")?;
                if fs
                    .stat(&dst, false)
                    .is_ok_and(|s| Some(ident(&s)) == source_id)
                {
                    return Err("member would replace its archive".into());
                }
                publish(&fs, &dst, !opt.keep, mode, time, |fd, _| {
                    let mut buf = [0u8; 32768];
                    let mut total = 0u64;
                    let mut trailing_hole = 0u64;
                    loop {
                        let n = data(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        total = total
                            .checked_add(n as u64)
                            .filter(|&t| t <= e.size)
                            .ok_or("archive member exceeds declared size")?;
                        if !opt.cpio && n >= 4096 && buf[..n].iter().all(|&b| b == 0) {
                            if fs.lseek_whence(fd, n as i64, libc::SEEK_CUR).is_ok() {
                                trailing_hole += n as u64;
                                continue;
                            }
                        }
                        trailing_hole = 0;
                        write_fd(fd, &buf[..n])?;
                    }
                    if total != e.size {
                        return Err("truncated archive member".into());
                    }
                    if trailing_hole > 0 {
                        // Extend i_size via lseek(-1) + 1-byte write (no Landlock TRUNCATE needed).
                        fs.lseek_whence(fd, -1, libc::SEEK_CUR).map_err(err)?;
                        write_fd(fd, &[0u8])?;
                    }
                    Ok(())
                })?;
                created.insert(dst);
            }
            _ => return Err(label(&dst, "unsupported special file")),
        }
        Ok(())
    };
    if pass {
        walk(&fs, opt, &names, None, None, &mut |e, data| {
            visit(0, e, data)
        })?;
    } else {
        input(&fs, opt.file, |read, _| {
            if opt.zip {
                return zip::read(read, opt, &mut found, &mut |e, data| visit(0, e, data));
            }
            codec::decode(
                opt.compression,
                &codec::Options::default(),
                read,
                &mut |stream| {
                    if opt.cpio {
                        selected_newc(stream, opt, &mut found, &mut visit)
                    } else {
                        tar::read(stream, &mut |e, data| {
                            if opt.selected(&e.path, &mut found) {
                                visit(0, e, data)
                            } else {
                                Ok(())
                            }
                        })
                    }
                },
            )
        })?;
    }
    finish(&mut groups, &mut hardlinks, &mut symlinks, &mut created)?;
    list_out.flush()?;
    for (dir, (mode, time)) in dirs.into_iter().rev() {
        metadata(&fs, &dir, mode, time)?
    }
    if let Some(i) = found.iter().position(|&hit| !hit) {
        return Err(label(opt.names[i], "no matching member"));
    }
    Ok(())
}

// Selection is by name, but newc stores data once per inode. Never materialize
// an unselected path. Only a skipped, early payload needs a replay buffer.
fn selected_newc(
    stream: &mut Source,
    opt: &Opt,
    found: &mut [bool],
    visit: &mut dyn FnMut(u64, Entry, &mut Source) -> Result,
) -> Result {
    #[derive(Default)]
    struct Links {
        waiting: Vec<Entry>,
        saved: Vec<u8>,
        delivered: bool,
        seen: u32,
    }
    let mut links = BTreeMap::new();
    let mut buffered = 0usize;
    let mut count = 0;
    let mut segment = 0;
    let flush = |links: &mut BTreeMap<_, Links>,
                 seg,
                 visit: &mut dyn FnMut(u64, Entry, &mut Source) -> Result| {
        for (_, group) in core::mem::take(links) {
            for e in group.waiting {
                visit(seg, e, &mut |_| Ok(0))?;
            }
        }
        Ok::<_, String>(())
    };
    let mut member = |seg, mut e: Entry, data: &mut Source| {
        count += 1;
        if count > 1_000_000 {
            return Err("archive entry limit exceeded".into());
        }
        if seg != segment {
            flush(&mut links, segment, visit)?;
            buffered = 0;
            segment = seg;
        }
        let selected = opt.selected(&e.path, found);
        if opt.names.is_empty() || opt.op == b't' || e.kind != Kind::File || e.links <= 1 {
            return if selected {
                visit(seg, e, data)
            } else {
                Ok(())
            };
        }
        let key = (e.device, e.ino);
        let e_links = e.links;
        let group = links.entry(key).or_default();
        group.seen += 1;
        if e.size > 0 {
            if group.delivered || !group.saved.is_empty() {
                return Err("conflicting cpio hard-link data".into());
            }
            if !selected {
                if let Some(mut first) = group.waiting.pop() {
                    first.size = e.size;
                    e = first;
                } else if group.seen >= e.links {
                    // No selected name and no more aliases to come.
                    links.remove(&(e.device, e.ino));
                    return Ok(());
                } else {
                    buffered += e.size as usize;
                    if buffered > 64 << 20 {
                        return Err("pending hardlink data exceeds 64 MiB".into());
                    }
                    group.saved.resize(e.size as usize, 0);
                    return exact(data, &mut group.saved);
                }
            }
            visit(seg, e, data)?;
            group.delivered = true;
            for other in group.waiting.drain(..) {
                visit(seg, other, &mut |_| Ok(0))?;
            }
        } else if selected {
            if group.delivered {
                return visit(seg, e, data);
            }
            if group.saved.is_empty() {
                group.waiting.push(e);
                return Ok(());
            }
            let bytes = core::mem::take(&mut group.saved);
            buffered -= bytes.len();
            e.size = bytes.len() as u64;
            let mut rest = bytes.as_slice();
            visit(seg, e, &mut |buf| {
                let n = buf.len().min(rest.len());
                buf[..n].copy_from_slice(&rest[..n]);
                rest = &rest[n..];
                Ok(n)
            })?;
            group.delivered = true;
        }
        if group.seen >= e_links && group.waiting.is_empty() {
            buffered -= group.saved.len();
            links.remove(&key);
        }
        Ok(())
    };
    if let Some((offset, prefix)) = cpio::read_prefix(stream, &mut member)? {
        let mut head = prefix.as_slice();
        let mut rest = |buf: &mut [u8]| {
            if head.is_empty() {
                return stream(buf);
            }
            let n = head.len().min(buf.len());
            buf[..n].copy_from_slice(&head[..n]);
            head = &head[n..];
            Ok(n)
        };
        codec::decode(None, &codec::Options::default(), &mut rest, &mut |tail| {
            cpio::read_segments(tail, &mut |seg, e, data| {
                member(offset.checked_add(seg).ok_or("segment overflow")?, e, data)
            })
        })?;
    }
    flush(&mut links, segment, visit)
}
