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
    run(&["mountpoint", "-q", path], 32)?;
    Ok(())
}
