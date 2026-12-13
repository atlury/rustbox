//! Offline package transaction in a disposable guest only.
use std::{fs, io, path::Path, process::Command};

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
        let version = Path::new("/run/rb-service");
        if matches!(boot, 2 | 3) {
            observed(boot - 1)?;
        } else {
            assert!(!version.try_exists()?);
        }
        "/"
    };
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
        let output = Command::new("/usr/bin/zpk")
            .env_clear()
            .env("PATH", "/usr/bin")
            .args([
                "--root",
                root,
                "--no-network",
                "--no-scripts",
                "--force-non-repository",
            ])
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
    let inspect = |v: u8| -> io::Result<()> {
        assert_eq!(fs::read_to_string(&installed)?, format!("{v}\n"));
        assert!(fs::read_to_string(&unit)?.contains(&format!("probe record {v}")));
        assert!(!unit.with_extension("toml.apk-new").try_exists()?);
        let owner = run(&["info", "-W", file])?;
        assert!(owner.contains(&format!("rb-test-{v}.0-r0")), "{owner}");
        Ok(())
    };
    if matches!(boot, 2 | 3) {
        inspect(boot - 1)?;
    }
    for v in [1, 2] {
        if boot != 0 && boot != v {
            continue;
        }
        let package = format!("/packages/rb-test-{v}.0-r0.apk");
        run(&["verify", &package])?;
        run(&["add", "--upgrade", &package])?;
        inspect(v)?;
        if v == 1 {
            assert!(!marker.try_exists()?);
            if boot == 1 {
                assert!(!Path::new("/run/rb-service").try_exists()?);
                toggle("enable")?;
                observed(1)?;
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
    Ok(())
}
