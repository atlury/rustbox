use crate::prelude::*;
/// Filesystem mounting — direct Linux mount(2) for virtual filesystems, plus fstab.

use linux::fs::Path;
use crate::syscall::{MS_NODEV, MS_NOEXEC, MS_NOSUID};

/// [R2-14] Mount /proc early via mount(2) so boot mode detection can read /proc/cmdline.
pub fn mount_proc_early() {
    let _ = linux::fs::create_dir_all("/proc");
    if !is_mountpoint("/proc") {
        let _ = crate::syscall::mount_fs(
            "proc",
            "/proc",
            "proc",
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            None,
        );
    }
}

/// Mount all essential virtual filesystems directly via mount(2) (no /bin/mount dependency),
/// safe on read-only root filesystems, and populate standard /dev/fd stdio symlinks.
pub fn mount_virtual_fs() -> Result<(), String> {
    let mut current_mounts = linux::fs::read_to_string("/proc/mounts").unwrap_or_default();

    let mounts: &[(&str, &str, &str, core::ffi::c_ulong, Option<&str>, bool)] = &[
        ("proc",     "/proc",          "proc",     MS_NOSUID | MS_NODEV | MS_NOEXEC, None,                                  true),
        ("sysfs",    "/sys",           "sysfs",    MS_NOSUID | MS_NODEV | MS_NOEXEC, None,                                  true),
        ("cgroup2",  "/sys/fs/cgroup", "cgroup2",  MS_NOSUID | MS_NODEV | MS_NOEXEC, None,                                  false),
        ("devtmpfs", "/dev",           "devtmpfs", MS_NOSUID,                        Some("mode=0755"),                     true),
        ("devpts",   "/dev/pts",       "devpts",   MS_NOSUID | MS_NOEXEC,            Some("gid=5,mode=620,ptmxmode=0666"),  true),
        ("tmpfs",    "/dev/shm",       "tmpfs",    MS_NOSUID | MS_NODEV,             Some("mode=1777"),                     false),
        ("tmpfs",    "/tmp",           "tmpfs",    MS_NOSUID | MS_NODEV,             Some("mode=1777"),                     true),
        ("tmpfs",    "/run",           "tmpfs",    MS_NOSUID | MS_NODEV,             Some("mode=0755"),                     true),
    ];

    let mut critical_failures = Vec::new();

    for &(src, target, fstype, flags, opts, required) in mounts {
        let _ = linux::fs::create_dir_all(target);

        if is_mounted_in(target, &current_mounts) || is_mountpoint(target) {
            continue;
        }

        let mut res = crate::syscall::mount_fs(src, target, fstype, flags, opts);
        if res.is_err() && target == "/dev/pts" {
            // Some minimal kernels/namespaces reject gid=5; retry without gid.
            res = crate::syscall::mount_fs(src, target, fstype, flags, Some("mode=620,ptmxmode=0666"));
        }

        match res {
            Ok(()) => {
                crate::logging::log(&format!("  Mounted {fstype} on {target}"));
                if target == "/proc" {
                    current_mounts = linux::fs::read_to_string("/proc/mounts").unwrap_or_default();
                }
            }
            Err(e) => {
                crate::logging::log(&format!("  WARNING: mount {fstype} on {target} failed: {e}"));
                if required {
                    critical_failures.push(format!("{target} ({fstype}): {e}"));
                }
            }
        }
    }

    ensure_dev_stdio_symlinks();

    if critical_failures.is_empty() {
        Ok(())
    } else {
        Err(critical_failures.join("; "))
    }
}

/// Ensure /dev/fd, /dev/stdin, /dev/stdout, /dev/stderr exist for bash/Kbuild process substitution.
fn ensure_dev_stdio_symlinks() {
    let links = [
        ("/proc/self/fd",   "/dev/fd"),
        ("/proc/self/fd/0", "/dev/stdin"),
        ("/proc/self/fd/1", "/dev/stdout"),
        ("/proc/self/fd/2", "/dev/stderr"),
    ];
    for (target, link) in links {
        if linux::fs::symlink_metadata(link).is_err() {
            let _ = linux::fs::symlink(target, link);
        }
    }
}

/// Mount filesystems from /etc/fstab (sys mode only)
pub fn mount_fstab() -> Result<(), String> {
    use rustbox_init_core::fstab;
    let text = match linux::fs::read("/etc/fstab") {
        Ok(t) => t,
        Err(e) if e.kind() == linux::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let mut mounts = linux::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut failed = false;
    for entry in fstab::entries(&text) {
        let entry = entry?;
        if !entry.automatic() { continue; }
        let source = fstab::source_path(&entry.source)?;
        let string = |s: Vec<u8>| String::from_utf8(s).map_err(|_| "non-UTF8 fstab field");
        let (device, target, kind) = (string(source)?, string(entry.target)?, string(entry.kind)?);
        if is_mounted_in(&target, &mounts) || is_mountpoint(&target) { continue; }
        entry.options.validate()?;
        let data = string(entry.options.data)?;
        let result = (|| -> linux::io::Result<()> {
            if entry.pass > 0 {
                let status = linux::process::Command::new("/sbin/fsck").args(["-a", &device]).status()?;
                if !matches!(status.code(), Some(0 | 1)) {
                    return Err(linux::io::Error::other("filesystem check failed"));
                }
            }
            linux::fs::create_dir_all(&target)?;
            crate::syscall::mount_fs(&device, &target, &kind, entry.options.flags, Some(&data))
        })();
        match result {
            Ok(()) => {
                mounts.push_str(&device);
                mounts.push(' ');
                mounts.push_str(&target);
                mounts.push('\n');
                crate::logging::log(&format!("  Mounted {device} on {target}"));
            }
            Err(e) => {
                failed |= !entry.options.nofail;
                crate::logging::log(&format!("  WARNING: mount {target} failed: {e}"));
            }
        }
    }
    if failed { Err("required fstab mount failed".into()) } else { Ok(()) }
}

/// Detect whether `path` is already mounted on a different device than its parent.
/// Works even before `/proc` is mounted and on read-only root filesystems.
fn is_mountpoint(path: &str) -> bool {
    let p = Path::new(path);
    let Some(parent) = p.parent() else {
        return false;
    };
    let (Ok(cur), Ok(par)) = (linux::fs::metadata(p), linux::fs::metadata(parent)) else {
        return false;
    };
    cur.dev() != par.dev()
}

/// [L-04] Check against a cached mounts string
fn is_mounted_in(path: &str, mounts: &str) -> bool {
    mounts.lines().any(|line| line.split_whitespace().nth(1).is_some_and(|field| rustbox_init_core::fstab::decode(field.as_bytes()) == path.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::is_mounted_in;

    #[test]
    fn detects_virtual_mounts_in_proc_mounts() {
        let sample = "proc /proc proc rw,nosuid,nodev,noexec 0 0\ndevpts /dev/pts devpts rw,nosuid,noexec 0 0\n";
        assert!(is_mounted_in("/proc", sample));
        assert!(is_mounted_in("/dev/pts", sample));
        assert!(!is_mounted_in("/sys", sample));
    }
}
