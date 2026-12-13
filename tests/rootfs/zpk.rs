//! Offline package transaction in a disposable guest only.
use std::{fs, io, path::Path, process::Command};

pub fn exercise(boot: u8) -> io::Result<()> {
    let root = if boot == 0 {
        "/run/zpk-probe"
    } else {
        "/zpk-probe"
    };
    if boot < 2 {
        fs::create_dir(root)?;
    }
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
    }
    if matches!(boot, 1 | 2) {
        return Ok(());
    }
    if boot != 4 {
        run(&["del", "rb-test"])?;
    }
    assert!(!installed.try_exists()?);
    assert!(!run(&["info"])?.contains("rb-test"));
    Ok(())
}
