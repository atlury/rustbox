//! Signed package transaction in a disposable guest only.
use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::Command,
};

fn accounts() -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let service = fs::symlink_metadata("/tmp/rb-identity")?;
    assert!(service.is_file());
    assert_eq!((service.uid(), service.gid()), (411,410));
    let mut report = format!("RBACCT {} {}", service.uid(), service.gid());
    for (name, mode, text) in [
        ("passwd", 0o644, "rbworker:x:411:410:Build worker:/:/bin/false\nrblog:x:101:101::/:/sbin/nologin\n"),
        ("group", 0o644, "builders:x:100:rbworker\nrbworker:x:410:\nrblog:x:101:\n"),
        ("shadow", 0o600, "rbworker:!:0:0:99999:7:::\nrblog:!:0:0:99999:7:::\n"),
        ("gshadow", 0o600, "builders:!::rbworker\nrbworker:!::\nrblog:!::\n"),
    ] {
        let path = format!("/etc/{name}");
        let st = fs::symlink_metadata(&path)?;
        assert!(st.is_file());
        assert_eq!((st.mode() & 0o777, st.uid(), st.gid()), (mode,0,0));
        assert_eq!(fs::read_to_string(path)?, text);
        report.push_str(&format!(" {}", st.ino()));
    }
    let mut console = fs::OpenOptions::new().write(true).open("/dev/console")?;
    console.write_all(format!("\n{report}\n").as_bytes())
}

fn recover() -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let replacement = Path::new("/tmp/rb-replacement");
    for _ in 0..500 {
        if fs::metadata(replacement).is_ok_and(|m| m.len() > 0) { break }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let pid = |path: &Path| -> io::Result<u32> {
        let stat = fs::symlink_metadata(path)?;
        assert!(stat.is_file());
        assert_eq!((stat.uid(), stat.gid()), (411, 410));
        fs::read_to_string(path)?.trim().parse().map_err(io::Error::other)
    };
    let old = pid(Path::new("/tmp/rb-first"))?;
    let new = pid(replacement)?;
    assert_ne!(old, new);
    assert!(!Path::new(&format!("/proc/{old}")).try_exists()?);
    let status = fs::read_to_string(format!("/proc/{new}/status"))?;
    assert!(status.lines().any(|s| s == "PPid:\t1"));
    assert!(status.lines().any(|s| s == "Name:\tprobe"));
    let mut console = fs::OpenOptions::new().write(true).open("/dev/console")?;
    console.write_all(format!("\nRBRECOVER {old} {new} 411 410\n").as_bytes())
}

fn observed(version: u8) -> io::Result<()> {
    let expected = version.to_string();
    for _ in 0..250 {
        if fs::read_to_string("/run/rb-service").as_deref().ok() == Some(&expected) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err(io::Error::other(format!(
        "missing service version {version}"
    )))
}

pub fn exercise(boot: u8) -> io::Result<()> {
    let root = if boot == 0 {
        fs::create_dir("/run/zpk-probe")?;
        let rule = "/etc/apk/protected_paths.d/10-rustbox-services.list";
        fs::create_dir_all("/run/zpk-probe/etc/apk/protected_paths.d")?;
        fs::copy(rule, format!("/run/zpk-probe{rule}"))?;
        "/run/zpk-probe"
    } else {
        // Only the private test disk booted by reboot.py can exercise live services.
        assert!(Path::new("/persistent-test").is_file());
        assert_eq!(
            fs::read_to_string("/sys/block/vda/serial")?.trim(),
            "RBPERSIST"
        );
        accounts()?;
        if Path::new("/expect-recovery").is_file() { recover()?; }
        let version = Path::new("/run/rb-service");
        if matches!(boot, 2 | 3) {
            observed(boot - 1)?;
        } else {
            assert!(!version.try_exists()?);
        }
        "/"
    };
    let remote = matches!(boot, 1 | 2) && Path::new("/test-repository").is_file();
    if remote {
        assert!(Command::new("/bin/ip").args(["link","set","lo","up"]).status()?.success());
    }
    let unit = Path::new(root).join("etc/rust-init/package/services/rb-service.toml");
    let marker = Path::new(root).join("etc/rust-init/enabled/rb-service");
    let toggle = |verb: &str| -> io::Result<()> {
        let out = Command::new("/usr/bin/rust-init")
            .args([verb, "rb-service"])
            .output()?;
        assert!(out.status.success(), "{verb}: {:?}", out.stderr);
        Ok(())
    };
    let run = |args: &[&str]| -> io::Result<String> {
        let mut cmd = Command::new("/usr/bin/zpk");
        if boot == 0 {
            cmd.args(["--force-non-repository", "--no-scripts"]);
        }
        if remote && (matches!(args[0], "update" | "upgrade") || args == ["add", "rb-test"]) {
            // Only for the synthetic loopback fixture in QEMU with -nic none.
            cmd.args(["--allow-insecure", "--timeout", "5"]);
        } else {
            cmd.arg("--no-network");
        }
        let output = cmd
            .env_clear()
            .env("PATH", "/usr/bin")
            .args(["--root", root])
            .args(args)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "zpk {args:?} failed with {} {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).to_string()
                    + &String::from_utf8_lossy(&output.stdout)
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    if boot < 2 {
        run(&["add", "--initdb"])?;
        let key = Path::new(root).join("etc/apk/keys/rustbox-test.rsa.pub");
        fs::create_dir_all(key.parent().unwrap())?;
        fs::copy("/packages/rustbox-test.rsa.pub", key)?;
    }
    let file = "/usr/share/rustbox/version";
    let installed = Path::new(root).join(file.trim_start_matches('/'));
    let hooks = |v: u8| -> io::Result<()> {
        if boot != 0 {
            let mut expected = String::from("post-install rb-test 1.0-r0 1\n");
            if v == 2 {
                expected.push_str("post-upgrade rb-test 2.0-r0 2\n");
            }
            assert_eq!(fs::read_to_string("/rb-hooks")?, expected);
        }
        Ok(())
    };
    let local = boot != 0 && Path::new("/expect-override").is_file();
    let admin = Path::new("/etc/rust-init/services/rb-service.toml");
    const OVERRIDE: &str = r#"[[service]]
name = "rb-service"
runlevel = "sysinit"
exec = "/usr/bin/probe record local"
oneshot = true
"#;
    let record = || -> io::Result<()> {
        if boot != 0 {
            let value = match fs::read_to_string(&installed) {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::NotFound => "-".into(),
                Err(e) => return Err(e),
            };
            let enabled = u8::from(marker.try_exists()?);
            let count = fs::read_to_string("/rb-hooks")?.lines().count();
            let mut line = format!("\nRBPKG {} {enabled} {count}\n", value.trim());
            let overridden = local && (boot > 1 || enabled == 1);
            let list = Command::new("/usr/bin/rust-init").arg("services").output()?;
            assert!(list.status.success());
            let text = String::from_utf8(list.stdout).map_err(io::Error::other)?;
            let rows: Vec<_> = text.lines().map(|row| row.split_whitespace().collect::<Vec<_>>())
                .filter(|row| row.first() == Some(&"rb-service")).collect();
            if overridden || value != "-" {
                let source = if overridden { "override" } else { "package" };
                let status = if enabled == 1 { "yes" } else { "no" };
                assert_eq!(rows, [["rb-service", "service", source, status]]);
            } else {
                assert!(rows.is_empty());
            }
            if overridden {
                use std::os::unix::fs::MetadataExt;
                let meta = fs::symlink_metadata(admin)?;
                assert!(meta.is_file() && !admin.with_extension("toml.apk-new").try_exists()?);
                assert_eq!((meta.uid(), meta.gid(), meta.mode() & 0o7777), (0, 0, 0o640));
                assert_eq!(fs::read_to_string(admin)?, OVERRIDE);
                line.push_str(&format!("RBCONFIG {}\n", meta.ino()));
            }
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/console")?
                .write_all(line.as_bytes())?;
        }
        Ok(())
    };
    let inspect = |v: u8| -> io::Result<()> {
        hooks(v)?;
        assert_eq!(fs::read_to_string(&installed)?, format!("{v}\n"));
        assert!(fs::read_to_string(&unit)?.contains(&format!("probe record {v}")));
        assert!(!unit.with_extension("toml.apk-new").try_exists()?);
        let owner = run(&["info", "-W", file])?;
        assert!(owner.contains(&format!("rb-test-{v}.0-r0")), "{owner}");
        record()
    };
    if matches!(boot, 2 | 3) {
        inspect(boot - 1)?;
    }
    for v in [1, 2] {
        if boot != 0 && boot != v {
            continue;
        }
        let package = format!("/packages/{v}/rb-test-{v}.0-r0.apk");
        run(&["verify", &package])?;
        if boot == 0 {
            if v == 2 {
                // An interrupted local copy must leave the old payload and owner intact.
                let short = "/run/rb-test-2.0-r0.apk";
                let data = fs::read(&package)?;
                fs::write(short, &data[..data.len() / 2])?;
                run(&["add", "--upgrade", short]).expect_err("incomplete local upgrade");
                inspect(1)?;
                fs::remove_file(short)?;
            }
            run(&["add", "--upgrade", &package])?;
        } else if remote {
            let transfer = |cut, args: &[&str]| crate::repository::transfer(v, cut, || run(args));
            let args = fs::read_to_string("/proc/cmdline")?;
            let mode = args.split_ascii_whitespace().find_map(|a| a.strip_prefix("rustbox.transfer="));
            if mode != Some("retry") {
                transfer(false, &["update"])??;
            }
            if v == 1 {
                transfer(false, &["add", "rb-test"])??;
            } else {
                if mode != Some("retry") {
                    let error = transfer(true, &["upgrade"])?.expect_err("short upgrade");
                    assert!(error.to_string().contains("rb-test"), "{error}");
                    inspect(1)?;
                    observed(1)?;
                    if mode == Some("interrupt") {
                        return Ok(());
                    }
                }
                transfer(false, &["upgrade"])??;
            }
        } else {
            fs::write("/etc/apk/repositories", format!("/packages/{v}\n"))?;
            if v == 1 {
                run(&["add", "rb-test"])?;
            } else {
                // An indexed but unavailable archive must leave v1 usable.
                let held = format!("{package}.held");
                fs::rename(&package, &held)?;
                let failed = run(&["upgrade"]);
                fs::rename(&held, &package)?;
                let error = failed.expect_err("missing update archive");
                assert!(error.to_string().contains("rb-test"), "{error}");
                inspect(1)?;
                observed(1)?;
                run(&["upgrade"])?;
            }
        }
        inspect(v)?;
        if v == 1 {
            assert!(!marker.try_exists()?);
            if boot == 1 {
                assert!(!Path::new("/run/rb-service").try_exists()?);
                toggle("enable")?;
                observed(1)?;
                if local {
                    use std::os::unix::fs::PermissionsExt;
                    fs::create_dir_all(admin.parent().unwrap())?;
                    let mut file = fs::File::create_new(admin)?;
                    file.write_all(OVERRIDE.as_bytes())?;
                    file.set_permissions(fs::Permissions::from_mode(0o640))?;
                }
                record()?;
            }
        }
        assert_eq!(marker.try_exists()?, boot != 0);
    }
    if matches!(boot, 1 | 2) {
        return Ok(());
    }
    if boot == 3 {
        toggle("disable")?;
    }
    if boot != 4 {
        run(&["del", "rb-test"])?;
    }
    assert!(!installed.try_exists()?);
    assert!(!unit.try_exists()? && !marker.try_exists()?);
    assert!(!run(&["info"])?.contains("rb-test"));
    hooks(2)?;
    record()
}
