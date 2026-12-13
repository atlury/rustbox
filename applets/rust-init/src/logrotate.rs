/// Log rotation — prevent /var/log and RAM /run/rust-init/log from filling up.
/// Tracks check cadence with monotonic `Instant` in RAM (immune to wall-clock jumps
/// and works cleanly on read-only root filesystems).

use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const DEFAULT_MAX_SIZE: u64 = 10 * 1024 * 1024; // 10 MB
const RAM_MAX_SIZE: u64 = 2 * 1024 * 1024;      // 2 MB cap per RAM log file
const DEFAULT_KEEP: usize = 5;
const RAM_KEEP: usize = 2;
const CHECK_INTERVAL: Duration = Duration::from_secs(300);

static LAST_ROTATE_CHECK: Mutex<Option<Instant>> = Mutex::new(None);

/// Rotate a single log file.
/// When `copy_truncate` is true (used for active RAM logs in `/run/rust-init/log`),
/// copies to `.1` and truncates the open inode in-place so running services with
/// `O_APPEND` descriptors do not keep writing unboundedly to an unlinked/renamed inode.
pub fn rotate_log(path: &str, max_size: u64, keep: usize, copy_truncate: bool) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() < max_size {
        return;
    }

    // Shift existing rotated files
    for i in (1..keep).rev() {
        let from = format!("{path}.{i}");
        let to = format!("{path}.{}", i + 1);
        let _ = std::fs::rename(&from, &to);
    }

    let rotated = format!("{path}.1");
    let rotated_ok = if copy_truncate {
        if std::fs::copy(path, &rotated).is_ok() {
            std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
                .is_ok()
        } else {
            false
        }
    } else if std::fs::rename(path, &rotated).is_ok() {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o640)
            .open(path);
        true
    } else {
        false
    };

    if rotated_ok {
        crate::logging::log(&format!("  Rotated log: {path}"));
    }
}

/// Rotate service logs in `/var/log` (rename) and RAM `/run/rust-init/log` (copy-truncate).
pub fn rotate_all_logs() {
    for (dir, max_size, keep, copy_truncate) in [
        ("/var/log", DEFAULT_MAX_SIZE, DEFAULT_KEEP, false),
        ("/run/rust-init/log", RAM_MAX_SIZE, RAM_KEEP, true),
    ] {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "log") {
                rotate_log(&path.to_string_lossy(), max_size, keep, copy_truncate);
            }
        }
    }
}

/// Check if any logs need rotation (called periodically from supervision loop).
/// Uses monotonic `Instant` in RAM so wall-clock jumps and RO rootfs never interfere.
pub fn check_rotation() {
    let now = Instant::now();
    {
        let mut guard = LAST_ROTATE_CHECK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = *guard {
            if now.duration_since(last) < CHECK_INTERVAL {
                return;
            }
        }
        *guard = Some(now);
    }

    rotate_all_logs();
}
