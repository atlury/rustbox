/// Filesystem mounting — direct Linux mount(2) for virtual filesystems, plus fstab.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use crate::syscall::{MS_NODEV, MS_NOEXEC, MS_NOSUID};

/// [R2-14] Mount /proc early via mount(2) so boot mode detection can read /proc/cmdline.
pub fn mount_proc_early() {
    let _ = std::fs::create_dir_all("/proc");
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
    let mut current_mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();

    let mounts: &[(&str, &str, &str, std::os::raw::c_ulong, Option<&str>, bool)] = &[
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
        let _ = std::fs::create_dir_all(target);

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
                    current_mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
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
        if std::fs::symlink_metadata(link).is_err() {
            let _ = std::os::unix::fs::symlink(target, link);
        }
    }
}

/// Mount filesystems from /etc/fstab (sys mode only)
pub fn mount_fstab() -> Result<(), String> {
    let text = match std::fs::read_to_string("/etc/fstab") {
        Ok(t) => t,
        Err(_) => return Ok(()),
    };

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }

        let device = parts[0];
        let target = parts[1];
        let fstype = parts[2];
        let options = parts[3];
        let pass = parts.get(5).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);

        if ["proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup2"].contains(&fstype) {
            continue;
        }
        if fstype == "swap" || target == "none" {
            continue;
        }
        if is_mounted(target) {
            continue;
        }

        // fsck if passno > 0
        if pass > 0 {
            crate::logging::log(&format!("  fsck {device}..."));
            let _ = std::process::Command::new("/sbin/fsck")
                .args(["-a", device])
                .status();
        }

        let _ = std::fs::create_dir_all(target);

        let status = std::process::Command::new("/bin/mount")
            .args(["-t", fstype, "-o", options, device, target])
            .status();

        match status {
            Ok(s) if s.success() => crate::logging::log(&format!("  Mounted {device} on {target}")),
            _ => crate::logging::log(&format!("  WARNING: mount {target} failed")),
        }
    }

    Ok(())
}

/// Detect whether `path` is already mounted on a different device than its parent.
/// Works even before `/proc` is mounted and on read-only root filesystems.
fn is_mountpoint(path: &str) -> bool {
    let p = Path::new(path);
    let Some(parent) = p.parent() else {
        return false;
    };
    let (Ok(cur), Ok(par)) = (std::fs::metadata(p), std::fs::metadata(parent)) else {
        return false;
    };
    cur.dev() != par.dev()
}

fn is_mounted(path: &str) -> bool {
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    is_mounted_in(path, &mounts) || is_mountpoint(path)
}

/// [L-04] Check against a cached mounts string
fn is_mounted_in(path: &str, mounts: &str) -> bool {
    mounts.lines().any(|line| line.split_whitespace().nth(1) == Some(path))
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
