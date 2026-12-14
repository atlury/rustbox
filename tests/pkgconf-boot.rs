//! Boot a Linux 6.12 image with the system's rust-init and the installed pkgconf.
//! Compile this driver for the host and the guest's static Linux target.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::symlink,
    path::Path,
    process::{Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

const PASS: &str = "RUSTBOX_BOOT_PASS";
const FAIL: &str = "RUSTBOX_BOOT_FAIL";
#[path = "rootfs/zpk.rs"]
mod zpk;
#[path = "rootfs/repository.rs"]
mod repository;
#[path = "rootfs/mounts.rs"]
mod mounts;
#[path = "rootfs/namespaces.rs"]
mod namespaces;
#[path = "rootfs/network.rs"]
mod network;
#[path = "module-tools/extended.rs"]
mod extended;

fn check_streams(query: impl Fn(&str, &[&str]) -> io::Result<std::process::Output>) -> io::Result<()> {
    let path = "/tmp/stream-check";
    let mut data = vec![b'x'; 65536];
    data.extend_from_slice(b"\n\x0b123456");
    fs::write(path, &data)?;
    let check = |cmd: &str, args: &[&str], status, bytes: &[u8]| -> io::Result<()> {
        let out = query(cmd, args)?;
        assert_eq!(out.status.code(), Some(status), "{cmd} {:?}", out.stderr);
        assert!(out.stdout == bytes, "{cmd} {args:?} output differs");
        Ok(())
    };
    check("wc", &["-l", path], 0, b"1 /tmp/stream-check\n")?;
    check("tail", &["-n1", path], 0, b"\x0b123456")?;
    data.rotate_right(7);
    check("tac", &[path], 0, &data)?;
    for program in [r#"BEGIN{print "keep";z=0;print 1/z}"#, r#"{print "keep";z=0;print 1/z}"#] {
        check("awk", &[program, path], 2, b"keep\n")?;
    }
    fs::remove_file(path)?;
    check("awk", &[r#"function f(){s="y";return "z"} BEGIN{s="x";s=s f();print s}"#], 0, b"xz\n")?;
    check("awk", &[r#"BEGIN{for(i=0;i<80000;i++) s=s "x";print length(s)}"#], 0, b"80000\n")?;
    writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?, "RUSTBOX_STREAM_PASS 7")
}

fn probe() -> Result<String, Box<dyn std::error::Error>> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let release = release.trim();
    assert!(release == "6.12" || release.starts_with("6.12."));
    assert_eq!(fs::read_link("/proc/1/exe")?, fs::canonicalize("/init")?);
    let query = |name: &str, args: &[&str]| {
        Command::new(format!("/bin/{name}"))
            .env_clear()
            .env("PKG_CONFIG_LIBDIR", "/pc")
            .args(args)
            .output()
    };
    if Path::new("/expect-rustbox").exists() {
        check_streams(query)?;
        let modules = query("lsmod", &[])?;
        assert!(modules.status.success(), "{:?}", modules.stderr);
        assert!(modules.stdout.starts_with(b"Module "));
        assert_eq!(query("gawk", &["BEGIN {print 6*7}"])?.stdout, b"42\n");
        assert_eq!(
            query("egrep", &["^Name: (root|leaf)$", "/pc/root.pc"])?.stdout,
            b"Name: root\n"
        );
        assert_eq!(
            query("fgrep", &["-c", "Version:", "/pc/root.pc"])?.stdout,
            b"1\n"
        );
        assert!(Path::new("/sbin/depmod").is_file());
        // Only a disposable VM test image contains this marker and kernel fixture.
        if Path::new("/module-test").exists() {
            let file = fs::read_to_string("/module-test")?;
            let file = file.trim();
            let run = |cmd: &str, args: &[&str]| -> io::Result<String> {
                let out = query(cmd, args)?;
                if !out.status.success() {
                    return Err(io::Error::other(format!(
                        "{cmd} {args:?}: {}",
                        String::from_utf8_lossy(&out.stderr)
                    )));
                }
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            };
            let module = run("modinfo", &["-F", "name", file])?;
            let key = module.trim();
            let present = || -> io::Result<bool> {
                Ok(run("lsmod", &[])?
                    .lines()
                    .any(|row| row.split_whitespace().next() == Some(key)))
            };
            if Path::new("/etc/modules").exists() {
                assert!(present()?, "PID 1 did not load {key}");
                if Path::new("/etc/tmpfiles.d/rustbox-test.conf").exists() {
                    use std::os::unix::fs::MetadataExt;
                    for (name, value) in [("rd_nr", "3"), ("rd_size", "12345")] {
                        let param = format!("/sys/module/{key}/parameters/{name}");
                        assert_eq!(fs::read_to_string(param)?.trim(), value);
                    }
                    assert_eq!(fs::read_to_string("/sys/block/ram0/size")?.trim(), "24690");
                    for (path, contents, uid, gid, mode) in [
                        ("/run/preserve", "first", 1234, 2345, 0o640),
                        ("/run/replace", "new", 3456, 4567, 0o604),
                    ] {
                        let file = fs::symlink_metadata(path)?;
                        assert!(file.is_file());
                        assert_eq!((file.uid(), file.gid(), file.mode() & 0o7777), (uid, gid, mode));
                        assert_eq!(fs::read_to_string(path)?, contents);
                    }
                    writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?,
                        "RUSTBOX_INIT_PASS brd parameters and tmpfiles ownership")?;
                }
                run("rmmod", &[key])?;
            }
            assert!(!present()?);
            run("depmod", &["-a"])?;
            if Path::new("/expect-modules").exists() {
                // Record the exact command results and two kernel views for Lean replay.
                let mut console = fs::OpenOptions::new().write(true).open("/dev/console")?;
                let mut observe = |cmd: &str, name: &str, ok: bool| -> io::Result<()> {
                    let loaded = run("lsmod", &[])?;
                    let rows = fs::read_to_string("/proc/modules")?;
                    let selection = |text: &str| {
                        ["fat", "msdos", "vfat"].map(|m| {
                            u8::from(text.lines().any(|l| l.split_whitespace().next() == Some(m)))
                        })
                    };
                    let bits = selection(&rows);
                    assert_eq!(bits, selection(&loaded));
                    let [f, m, v] = bits;
                    writeln!(console, "RBMOD {cmd} {name} {} {f} {m} {v}", u8::from(ok))
                };
                observe("init", "both", true)?;
                for fs in ["vfat", "msdos"] {
                    assert!(Path::new("/sys/module/fat/holders").join(fs).exists());
                    assert_eq!(run("modinfo", &["-F", "depends", fs])?.trim(), "fat");
                }
                for (cmd, name, expected) in [
                    ("rmmod", "fat", false),
                    ("rmmod", "vfat", true),
                    ("rmmod", "fat", false),
                    ("rmmod", "msdos", true),
                    ("rmmod", "fat", true),
                    ("modprobe", "msdos", true),
                    ("modprobe", "vfat", true),
                    ("modprobe", "msdos", true),
                    ("rmmod", "msdos", true),
                    ("rmmod", "vfat", true),
                    ("rmmod", "fat", true),
                ] {
                    let ok = query(cmd, &[name])?.status.success();
                    observe(cmd, name, ok)?;
                    assert_eq!(ok, expected, "{cmd} {name}");
                }
                for fs in ["fat", "msdos", "vfat"] {
                    assert!(!Path::new("/sys/module").join(fs).exists());
                }
                writeln!(
                    fs::OpenOptions::new().write(true).open("/dev/console")?,
                    "RUSTBOX_DEPENDENCY_PASS fat msdos vfat"
                )?;
            }
            if Path::new("/lib/modules/6.12.0/kernel/net/bridge/bridge.ko").is_file() {
                let names = ["llc", "stp", "bridge"];
                let plan = run("modprobe", &["--show-depends", "bridge"])?;
                let order: Vec<_> = plan.lines().map(|l| {
                    Path::new(l.strip_prefix("insmod ").unwrap()).file_stem().unwrap()
                }).collect();
                assert_eq!(order, names);
                let mut console = fs::OpenOptions::new().write(true).open("/dev/console")?;
                for (cmd, name) in [
                    ("modprobe", "bridge"),
                    ("rmmod", "llc"),
                    ("rmmod", "stp"),
                    ("modprobe", "bridge"),
                    ("rmmod", "bridge"),
                    ("rmmod", "llc"),
                    ("modprobe", "stp"),
                    ("rmmod", "stp"),
                    ("rmmod", "llc"),
                    ("rmmod", "llc"),
                ] {
                    let ok = query(cmd, &[name])?.status.success();
                    let listed = run("lsmod", &[])?;
                    let raw = fs::read_to_string("/proc/modules")?;
                    let bits = names.map(|m| {
                        let present = |s: &str| s.lines().any(|l| l.split_whitespace().next() == Some(m));
                        assert_eq!(present(&listed), present(&raw));
                        assert_eq!(present(&raw), Path::new("/sys/module").join(m).exists());
                        u8::from(present(&raw))
                    });
                    for i in 1..3 {
                        let holders = Path::new("/sys/module").join(names[i - 1]).join("holders");
                        assert_eq!(holders.join(names[i]).exists(), bits[i] == 1);
                    }
                    let [a, b, c] = bits;
                    writeln!(console, "RBCHAIN {cmd} {name} {} {a}{b}{c}", u8::from(ok))?;
                }
                extended::exercise(run)?;
            }
            run("modprobe", &[key])?;
            assert!(present()?);
            run("rmmod", &[key])?;
            assert!(!present()?);
            run("insmod", &[file])?;
            assert!(present()?);
            run("modprobe", &["-r", key])?;
            assert!(!present()?);
            writeln!(
                fs::OpenOptions::new().write(true).open("/dev/console")?,
                "RUSTBOX_MODULE_PASS {key}"
            )?;
        }
    }
    if Path::new("/expect-zpk").exists() {
        zpk::exercise(0)?;
        writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?, "RUSTBOX_ZPK_PASS signed 1.0 2.0 removed")?;
    }
    if Path::new("/expect-network").exists() {
        network::exercise()?;
        writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?, "RUSTBOX_NETWORK_PASS loopback IPv4 IPv6 DNS HTTP")?;
    }
    if Path::new("/expect-namespaces").exists() {
        namespaces::exercise()?;
        writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?, "RUSTBOX_NAMESPACE_PASS 62 selections and private mount")?;
    }
    if Path::new("/expect-mounts").exists() {
        mounts::exercise()?;
        writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?, "RUSTBOX_MOUNT_PASS fstab tmpfs bind")?;
    }
    if fs::read_to_string("/proc/cmdline")?.split_whitespace().any(|arg| arg == "rustbox.disk=1") {
        mounts::disk()?;
        writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?, "RUSTBOX_DISK_PASS vda dos 2048 8192")?;
    }
    if fs::read_to_string("/proc/cmdline")?.split_whitespace().any(|arg| arg == "rustbox.swap=1") {
        mounts::swap()?;
        writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?, "RUSTBOX_SWAP_PASS active priority 17 removed")?;
    }
    if Path::new("/volume.ext4").exists() && Path::new("/expect-mounts").exists() {
        mounts::volume()?;
        writeln!(fs::OpenOptions::new().write(true).open("/dev/console")?, "RUSTBOX_VOLUME_PASS loop freeze thaw trim remount detach")?;
    }
    let version = query("pkgconf", &["--version"])?;
    assert!(version.status.success());
    assert_eq!(version.stdout, b"1.8.1\n");
    let flags = query("pkg-config", &["--static", "--libs", "root"])?;
    let profile = if Path::new("/expect-enosys").exists() {
        assert_eq!(flags.status.code(), Some(1));
        assert!(flags.stdout.is_empty());
        let diagnostic = String::from_utf8(flags.stderr)?;
        assert!(
            diagnostic.contains("landlock_create_ruleset: Linux errno 38"),
            "{diagnostic}"
        );
        "missing-landlock-rejected"
    } else {
        assert!(
            flags.status.success(),
            "{}",
            String::from_utf8_lossy(&flags.stderr)
        );
        assert_eq!(flags.stdout, b"-lroot -lleaf \n");
        let missing = query("pkgconf", &["--exists", "absent"])?;
        assert_eq!(missing.status.code(), Some(1));
        let outside = query("pkgconf", &["--modversion", "outside"])?;
        assert_eq!(outside.status.code(), Some(1));
        assert!(outside.stdout.is_empty());
        "confined-query"
    };
    Ok(format!("{release} {} {profile}", env::consts::ARCH))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    if let [cmd]=args.as_slice() && matches!(cmd.as_str(),"namespaces"|"hold-namespaces") {
        return Ok(namespaces::report(cmd=="hold-namespaces")?);
    }
    if args == ["recover"] && cfg!(target_os = "linux") {
        assert!(Path::new("/expect-recovery").is_file());
        assert_eq!(fs::read_to_string("/sys/block/vda/serial")?.trim(), "RBPERSIST");
        let first = Path::new("/tmp/rb-first");
        let failed = !first.try_exists()?;
        let path = if failed { first } else { Path::new("/tmp/rb-replacement") };
        let mut record = fs::File::create_new(path)?;
        writeln!(record, "{}", std::process::id())?;
        if failed {
            std::process::exit(17);
        }
        loop { std::thread::park(); }
    }
    if args == ["identity"] && cfg!(target_os = "linux") {
        use std::os::unix::fs::MetadataExt;
        assert!(Path::new("/persistent-test").is_file());
        let file = fs::File::create_new("/tmp/rb-identity")?;
        let identity = file.metadata()?;
        assert_eq!((identity.uid(), identity.gid()), (411,410));
        return Ok(());
    }
    if let [command,version]=args.as_slice() && command=="record" && cfg!(target_os="linux"){
        assert!(Path::new("/persistent-test").is_file());
        assert_eq!(fs::read_to_string("/sys/block/vda/serial")?.trim(),"RBPERSIST");
        let local = version == "local";
        let payload;
        let version = if local {
            assert!(Path::new("/expect-override").is_file());
            payload = fs::read_to_string("/usr/share/rustbox/version")?;
            payload.trim()
        } else {
            version.as_str()
        };
        assert!(matches!(version,"1"|"2"));
        // Finish the serial record before the observer can request shutdown.
        // Formatting directly into the console lets PID 1 split the record.
        let mut ready = fs::File::create_new("/run/rb-service")?;
        let source = if local { "local-" } else { "" };
        let marker = format!("\nRUSTBOX_SERVICE_PASS {source}{version}\n");
        fs::OpenOptions::new().write(true).open("/dev/console")?.write_all(marker.as_bytes())?;
        ready.write_all(version.as_bytes())?;
        return Ok(())
    }
    if args.is_empty() && cfg!(target_os = "linux") {
        let mut console = fs::OpenOptions::new().write(true).open("/dev/console")?;
        if Path::new("/persistent-test").is_file() {
            let cmdline=fs::read_to_string("/proc/cmdline")?;
            let stage=cmdline.split_ascii_whitespace().find_map(|s|s.strip_prefix("rustbox.stage=")).unwrap_or("").parse::<u8>()?;
            assert!((1..=4).contains(&stage));
            assert_eq!(fs::read_link("/proc/1/exe")?,fs::canonicalize("/sbin/init")?);
            assert_eq!(fs::read_to_string("/sys/block/vda/serial")?.trim(),"RBPERSIST");
            let result=std::panic::catch_unwind(||zpk::exercise(stage));
            match result {
                Ok(Ok(()))=>console.write_all(format!("\nRUSTBOX_PERSIST_PASS {stage} signed\n").as_bytes())?,
                err=>writeln!(console,"{FAIL} stage {stage} {err:?}")?,
            }
            Command::new("/usr/bin/rust-init").arg("poweroff").status()?;
            return Ok(())
        }
        let result = std::panic::catch_unwind(probe);
        match result {
            Ok(Ok(detail)) => console.write_all(format!("\n{PASS} {detail}\n").as_bytes())?,
            Ok(Err(error)) => writeln!(console, "{FAIL} {error}")?,
            Err(error) => writeln!(console, "{FAIL} {:?}", error.downcast_ref::<String>())?,
        }
        return Ok(());
    }
    if let [flag, arch, kernel, image, work] = args.as_slice()
        && flag == "--image"
    {
        fs::create_dir(work)?;
        return boot(
            arch,
            Path::new(kernel),
            Path::new(image),
            Path::new(work),
            "confined-query",
        );
    }
    let [arch, kernel, init, pkgconf, guest, work, mode] = args.as_slice() else {
        return Err(
            "ARCH KERNEL RUST_INIT PKGCONF GUEST_DRIVER NEW_DIRECTORY confined|enosys|stage".into(),
        );
    };

    fs::create_dir(work)?;
    let work = fs::canonicalize(work)?;
    let root = work.join("root");
    for dir in ["bin", "etc", "proc", "sys", "run", "tmp", "pc"] {
        fs::create_dir_all(root.join(dir))?;
    }
    if mode != "stage" {
        fs::copy(init, root.join("init"))?;
    }
    fs::copy(guest, root.join("bin/probe"))?;
    if mode == "stage" {
        fs::create_dir(root.join("dev"))?;
        fs::write(root.join("expect-rustbox"), [])?;
        fs::create_dir(root.join("usr"))?;
        fs::rename(root.join("bin"), root.join("usr/bin"))?;
        symlink("usr/bin", root.join("bin"))?;
    } else {
        fs::copy(pkgconf, root.join("bin/pkgconf"))?;
        symlink("pkgconf", root.join("bin/pkg-config"))?;
    }
    fs::write(
        root.join("etc/init.toml"),
        "[system]\nboot_mode = \"sys\"\n[[service]]\nname = \"pkgconf-probe\"\nexec = \"/bin/probe\"\nrunlevel = \"sysinit\"\noneshot = true\n",
    )?;
    for (name, requires) in [("root", "Requires.private: leaf >= 2\n"), ("leaf", "")] {
        fs::write(
            root.join(format!("pc/{name}.pc")),
            format!(
                "Name: {name}\nDescription: boot check\nVersion: 2\nLibs: -l{name}\n{requires}"
            ),
        )?;
    }
    fs::copy(root.join("pc/leaf.pc"), root.join("outside.pc"))?;
    symlink("/outside.pc", root.join("pc/outside.pc"))?;
    let profile = match mode.as_str() {
        "enosys" => {
            fs::write(root.join("expect-enosys"), [])?;
            "missing-landlock-rejected"
        }
        "stage" => return Ok(()),
        "confined" => "confined-query",
        _ => return Err("unknown Landlock expectation".into()),
    };
    fs::write(
        work.join("console.mtree"),
        "#mtree\ndev type=dir mode=0755 uid=0 gid=0\ndev/console type=char mode=0600 uid=0 gid=0 device=native,5,1\n",
    )?;
    let archive = work.join("initramfs.cpio");
    let status = Command::new("bsdtar")
        .current_dir(&work)
        .args(["--format=newc", "--uid", "0", "--gid", "0", "-cf"])
        .arg(&archive)
        .args(["@console.mtree", "-C", "root", "."])
        .status()?;
    assert!(status.success());
    boot(arch, Path::new(kernel), &archive, &work, profile)
}

fn boot(
    arch: &str,
    kernel: &Path,
    archive: &Path,
    work: &Path,
    profile: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut qemu = Command::new(format!("qemu-system-{arch}"));
    let console = match arch {
        "aarch64" => {
            qemu.args(["-machine", "virt", "-cpu", "cortex-a72"]);
            "ttyAMA0"
        }
        "x86_64" => {
            qemu.args(["-machine", "q35", "-cpu", "max"]);
            "ttyS0"
        }
        _ => return Err("unknown target architecture".into()),
    };
    let disk = env::var_os("RUSTBOX_TEST_DISK").is_some();
    if disk {
        // The guest sees a fresh, read-only 16 MiB DOS disk. No host device is attached.
        let path = work.join("test.raw");
        let mut image = fs::File::create_new(&path)?;
        image.set_len(16 << 20)?;
        let mut sector = [0u8; 512];
        sector[440..444].copy_from_slice(&0x52424f58u32.to_le_bytes());
        sector[450] = 0x83;
        sector[454..458].copy_from_slice(&2048u32.to_le_bytes());
        sector[458..462].copy_from_slice(&8192u32.to_le_bytes());
        sector[510..].copy_from_slice(&[0x55, 0xaa]);
        image.write_all(&sector)?;
        qemu.arg("-drive")
            .arg(format!("if=none,id=test,format=raw,readonly=on,file={}", path.display().to_string().replace(',', ",,")))
            .args(["-device", if arch == "aarch64" { "virtio-blk-device,drive=test" } else { "virtio-blk-pci,drive=test" }]);
    }
    let volume = env::var_os("RUSTBOX_TEST_VOLUME").is_some();
    let swap = env::var_os("RUSTBOX_TEST_SWAP").is_some();
    if swap {
        assert!(!disk, "run the writable fixture separately");
        let path=work.join("swap.raw");
        fs::File::create_new(&path)?.set_len(16<<20)?;
        let model=if arch=="aarch64" {"virtio-blk-device"} else {"virtio-blk-pci"};
        qemu.arg("-drive")
            .arg(format!("if=none,id=swap,format=raw,snapshot=on,file={}",path.display().to_string().replace(',',",,")))
            .arg("-device").arg(format!("{model},drive=swap,serial=RBTESTSWAP"));
    }
    let serial = work.join("serial.log");
    let mut child = qemu
        .args([
            "-accel",
            "tcg",
            "-m",
            "768",
            "-nic",
            "none",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-no-reboot",
            "-kernel",
        ])
        .arg(kernel)
        .arg("-initrd")
        .arg(archive)
        .arg("-append")
        .arg(format!(
            "console={console} rdinit=/init lsm=landlock panic=1 rustbox.disk={} rustbox.swap={}", u8::from(disk),u8::from(swap)
        ))
        .stdin(Stdio::null())
        .stdout(fs::File::create(&serial)?)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let expected = format!(" {arch} {profile}");
    let result = 'observe: loop {
        let bytes = fs::read(&serial)?;
        let log = String::from_utf8_lossy(&bytes);
        if let Some(line) = log
            .lines()
            .find(|l| l.starts_with(PASS) && l.ends_with(&expected))
        {
            for (requested,marker) in [(disk,"RUSTBOX_DISK_PASS "), (swap,"RUSTBOX_SWAP_PASS "), (volume,"RUSTBOX_VOLUME_PASS ")] {
                if requested && !log.lines().any(|l|l.starts_with(marker)) {
                    break 'observe Err(io::Error::other(format!("missing {marker}")));
                }
            }
            println!("{line}");
            break Ok(());
        }
        if log.lines().any(|l| l.starts_with(FAIL))
            || child.try_wait()?.is_some()
            || Instant::now() >= deadline
        {
            break Err(io::Error::other(format!(
                "boot probe failed; see {}",
                serial.display()
            )));
        }
        sleep(Duration::from_millis(200));
    };
    if child.try_wait()?.is_none() {
        child.kill()?;
    }
    child.wait()?;
    Ok(result?)
}
