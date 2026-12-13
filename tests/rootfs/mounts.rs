//! Only called by the boot probe in a disposable initramfs.
use std::{fs, io, os::unix::fs::PermissionsExt, path::Path, process::Command};

pub fn exercise() -> io::Result<()> {
    let run = |args: &[&str], expected: i32| -> io::Result<String> {
        let o = Command::new(format!("/usr/bin/{}", args[0]))
            .env_clear()
            .args(&args[1..])
            .output()?;
        if o.status.code() != Some(expected) {
            return Err(io::Error::other(format!(
                "{args:?} {} {}",
                o.status,
                String::from_utf8_lossy(&o.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let path = "/mnt/boot volume";
    for cycle in 0..2 {
        run(&["mountpoint", "-q", path], 0)?;
        assert!(!Path::new("/mnt/off").try_exists()?);
        assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o750);
        let flags = run(&["findmnt", "-nr", "-M", path, "-o", "OPTIONS"], 0)?;
        for option in ["rw", "nosuid", "nodev", "noexec", "size=2048k"] {
            assert!(flags.trim().split(',').any(|v| v == option), "{flags}");
        }
        assert_eq!(
            run(&["findmnt", "-nro", "TARGET", "-T", path], 0)?.trim(),
            r"/mnt/boot\x20volume"
        );
        fs::write(format!("{path}/marker"), b"ok")?;
        run(&["mount", "-a"], 0)?;
        assert!(Path::new(&format!("{path}/marker")).try_exists()?);
        run(&["umount", path], 0)?;
        run(&["mountpoint", "-q", path], 32)?;
        if cycle == 0 {
            run(&["mount", "-a"], 0)?;
        }
    }
    run(&["mount", "-t", "tmpfs", "-o", "size=1m", "tmpfs", path], 0)?;
    for dir in ["from", "to"] {
        fs::create_dir(format!("{path}/{dir}"))?;
    }
    let from = format!("{path}/from");
    let to = format!("{path}/to");
    fs::write(format!("{from}/file"), b"bound")?;
    run(&["mount", "-B", &from, &to], 0)?;
    assert_eq!(fs::read(format!("{to}/file"))?, b"bound");
    run(&["mountpoint", "-q", &to], 0)?;
    run(&["umount", &to, path], 0)?;
    run(
        &[
            "mount",
            "-t",
            "tmpfs",
            "-o",
            "nosuid,nodev,noexec",
            "tmpfs",
            path,
        ],
        0,
    )?;
    let hold = fs::File::open(path)?;
    run(&["umount", path], 32)?;
    let report = run(&["umount", "-rv", path], 0)?;
    assert_eq!(report, format!("{path} remounted read-only\n"));
    let flags = run(&["findmnt", "-nr", "-M", path, "-o", "OPTIONS"], 0)?;
    for option in ["ro", "nosuid", "nodev", "noexec"] {
        assert!(flags.trim().split(',').any(|v| v == option), "{flags}");
    }
    assert_eq!(
        fs::write(format!("{path}/blocked"), b"no")
            .unwrap_err()
            .raw_os_error(),
        Some(30)
    );
    drop(hold);
    run(&["umount", path], 0)?;

    // A nested child and its parent must both go away, with other types untouched.
    run(&["mount", "-t", "ramfs", "ramfs", path], 0)?;
    fs::create_dir(&to)?;
    run(&["mount", "-t", "ramfs", "ramfs", &to], 0)?;
    let report = run(&["umount", "-av", "-t", "ramfs"], 0)?;
    assert_eq!(report, format!("{to} unmounted\n{path} unmounted\n"));
    run(&["mountpoint", "-q", "/proc"], 0)?;
    run(&["mountpoint", "-q", path], 32)?;
    Ok(())
}

fn check(cmd: &str, args: &[&str]) -> io::Result<String> {
    let o = Command::new(format!("/usr/bin/{cmd}"))
        .env_clear()
        .args(args)
        .output()?;
    if !o.status.success() {
        return Err(io::Error::other(format!(
            "{cmd} {args:?} {} {}",
            o.status,
            String::from_utf8_lossy(&o.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

// Use the bytes of the guest block device as an oracle for the CLI tags.
fn header(device: &str) -> io::Result<[u8; 4096]> {
    use std::os::unix::fs::{FileExt, FileTypeExt};
    let file = fs::File::open(device)?;
    assert!(file.metadata()?.file_type().is_block_device());
    let mut data = [0; 4096];
    file.read_exact_at(&mut data, 0)?;
    Ok(data)
}

fn tag(device: &str, key: &str, value: &str) -> io::Result<()> {
    let output = check("blkid", &["-p", "-s", key, "-o", "value", device])?;
    assert_eq!(output, format!("{value}\n"), "{device} {key}");
    Ok(())
}

fn uuid(device: &str, bytes: &[u8]) -> io::Result<()> {
    let digits = format!("{:032x}", u128::from_be_bytes(bytes.try_into().unwrap()));
    assert_ne!(digits, "0".repeat(32));
    tag(
        device,
        "UUID",
        &format!(
            "{}-{}-{}-{}-{}",
            &digits[..8],
            &digits[8..12],
            &digits[12..16],
            &digits[16..20],
            &digits[20..]
        ),
    )
}

pub fn disk() -> io::Result<()> {
    let device = "/dev/vda";
    assert!(Path::new(device).exists(), "no virtio disk");
    let before = header(device)?;
    assert_eq!(&before[510..512], &[0x55, 0xaa]);
    assert_eq!(&before[440..444], &0x52424f58_u32.to_le_bytes());
    tag(device, "PTUUID", "52424f58")?;
    tag(device, "PTTYPE", "dos")?;
    assert_eq!(before, header(device)?);
    assert_eq!(check("fdisk", &["-s", device])?.trim(), "16384");
    assert!(
        check("sfdisk", &["-d", device])?
            .contains("/dev/vda1 : start=        2048, size=        8192, type=83")
    );
    assert_eq!(
        check("lsblk", &["-bnro", "NAME,SIZE,RO,TYPE", device])?,
        "vda 16777216 1 disk\nvda1 4194304 1 part\n"
    );
    assert_eq!(
        check("mountpoint", &["-x", device])?,
        check("lsblk", &["-dnro", "MAJ:MIN", device])?
    );
    assert!(check("free", &["-b"])?.contains("Mem:"));
    assert_eq!(check("ps", &["-p", "1", "-o", "pid="])?.trim(), "1");
    Ok(())
}

pub fn swap() -> io::Result<()> {
    let disk = "/dev/vda";
    assert_eq!(
        fs::read_to_string("/sys/block/vda/serial")?.trim(),
        "RBTESTSWAP"
    );
    assert_eq!(fs::read_to_string("/sys/block/vda/size")?.trim(), "32768");
    let table = || fs::read_to_string("/proc/swaps");
    assert_eq!(table()?.lines().count(), 1);
    check("mkswap", &["-L", "rb-swap", disk])?;
    let before = header(disk)?;
    assert_eq!(&before[4086..], b"SWAPSPACE2");
    assert_eq!(&before[1052..1060], b"rb-swap\0");
    assert_eq!(&before[1028..1032], &4095_u32.to_le_bytes());
    uuid(disk, &before[1036..1052])?;
    tag(disk, "TYPE", "swap")?;
    tag(disk, "LABEL", "rb-swap")?;
    assert_eq!(before, header(disk)?);
    check("swapon", &["-p", "17", disk])?;
    let active = table()?;
    assert_eq!(active.lines().count(), 2);
    let entry: Vec<_> = active
        .lines()
        .nth(1)
        .unwrap()
        .split_ascii_whitespace()
        .collect();
    assert_eq!(entry[0], disk);
    assert_eq!(entry[4], "17");
    assert_eq!(check("swapon", &["-s"])?, active);
    check("swapoff", &[disk])?;
    assert_eq!(table()?.lines().count(), 1);
    Ok(())
}

pub fn volume() -> io::Result<()> {
    use std::{sync::mpsc, thread, time::Duration};
    for _ in 0..2 {
        assert!(check("dmesg", &["-t", "-k"])?.contains("Linux version 6.12"));
    }
    let image = "/volume.ext4";
    let dir = "/mnt/test";
    assert_eq!(fs::metadata(image)?.len(), 16 << 20);
    fs::create_dir(dir)?;
    let dev = check("losetup", &["--find", "--show", image])?;
    let dev = dev.trim();
    assert!(dev.starts_with("/dev/loop"));
    let before = header(dev)?;
    assert_eq!(&before[1080..1082], &[0x53, 0xef]);
    uuid(dev, &before[1128..1144])?;
    tag(dev, "TYPE", "ext4")?;
    assert_eq!(before, header(dev)?);
    assert_eq!(check("lsblk", &["-dnro", "RO", dev])?.trim(), "0");
    check("mount", &["-t", "ext4", dev, dir])?;
    fs::write("/mnt/test/before", b"preserved")?;
    check("fsfreeze", &["--freeze", dir])?;
    let (tx, rx) = mpsc::channel();
    let write = thread::spawn(move || {
        tx.send(()).unwrap();
        fs::write("/mnt/test/after", b"resumed")
    });
    rx.recv().unwrap();
    thread::sleep(Duration::from_millis(150));
    let blocked = !write.is_finished();
    check("fsfreeze", &["-u", dir])?;
    write.join().unwrap()?;
    assert!(blocked);
    let trimmed = check("fstrim", &["-v", "-m", "4096", dir])?;
    let n = trimmed
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(n > 0 && n < 16 << 20);
    check("umount", &[dir])?;
    check("losetup", &["-d", dev])?;
    let ro = check("losetup", &["-fr", "--show", image])?;
    let ro = ro.trim();
    assert_eq!(check("lsblk", &["-dnro", "RO", ro])?.trim(), "1");
    uuid(ro, &before[1128..1144])?;
    check("mount", &["-t", "ext4", "-o", "ro", ro, dir])?;
    assert_eq!(fs::read("/mnt/test/before")?, b"preserved");
    assert_eq!(fs::read("/mnt/test/after")?, b"resumed");
    assert!(fs::write("/mnt/test/rejected", b"x").is_err());
    check("umount", &[dir])?;
    check("losetup", &["-d", ro])?;
    let id = ro.strip_prefix("/dev/").unwrap();
    let capacity = || fs::read_to_string(format!("/sys/block/{id}/size"));
    assert_eq!(capacity()?.trim(), "0");
    check(
        "losetup",
        &["-r", "-o", "4K", "--sizelimit", "1M", ro, image],
    )?;
    assert_eq!(capacity()?.trim(), "2048");
    assert_eq!(
        fs::read_to_string(format!("/sys/block/{id}/loop/offset"))?.trim(),
        "4096"
    );
    check("losetup", &["-d", ro])?;
    assert_eq!(capacity()?.trim(), "0");
    Ok(())
}
