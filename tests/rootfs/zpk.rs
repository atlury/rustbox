//! Offline package transaction in a disposable guest only.
use std::{fs, io, path::Path, process::Command};

pub fn exercise() -> io::Result<()> {
    let root = "/run/zpk-probe";
    fs::create_dir(root)?;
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
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    run(&["add", "--initdb"])?;
    let file = "/usr/share/rustbox/version";
    let installed = Path::new(root).join(file.trim_start_matches('/'));
    for v in [1, 2] {
        let package = format!("/packages/rb-test-{v}.0-r0.apk");
        // Only these unsigned, locally generated text fixtures are accepted here.
        run(&["--allow-untrusted", "add", "--upgrade", &package])?;
        assert_eq!(fs::read_to_string(&installed)?, format!("{v}\n"));
        let owner = run(&["info", "-W", file])?;
        assert!(owner.contains(&format!("rb-test-{v}.0-r0")), "{owner}");
    }
    run(&["del", "rb-test"])?;
    assert!(!installed.try_exists()?);
    assert!(!run(&["info"])?.contains("rb-test"));
    Ok(())
}
