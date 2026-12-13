/// Logging — write to kmsg (kernel log), file (with RAM fallback for RO rootfs), or stderr.
/// [R5-03] Supports reconfiguration after config load via reconfigure().

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Mutex, RwLock};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

// 0=stderr, 1=kmsg, 2=file
static LOG_MODE: AtomicU8 = AtomicU8::new(0);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static LOG_FILE_PATH: RwLock<Option<String>> = RwLock::new(None);
static KMSG_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

const RAM_LOG_DIR: &str = "/run/rust-init/log";

pub fn init() {
    // Default to kmsg if /dev/kmsg exists (PID 1 mode), stderr otherwise
    if std::path::Path::new("/dev/kmsg").exists() && std::process::id() == 1 {
        LOG_MODE.store(1, Ordering::Release);
    }
}

/// Drop cached `/dev/kmsg` descriptor prior to unmount/shutdown so no open FD pins mounts.
pub fn release_for_shutdown() {
    SHUTTING_DOWN.store(true, Ordering::Release);
    if let Ok(mut guard) = KMSG_FILE.lock() {
        *guard = None;
    }
}

/// [R5-03] Reconfigure logging target after config is loaded.
/// On read-only root filesystems where `directory` cannot be written, automatically
/// falls back to `/run/rust-init/log/rust-init.log` (RAM tmpfs), then `/dev/kmsg`/stderr.
pub fn reconfigure(target: &str, directory: &str) {
    match target {
        "kmsg" => LOG_MODE.store(1, Ordering::Release),
        "file" => {
            if let Some(writable_path) = resolve_writable_log_path(directory) {
                if let Ok(mut guard) = LOG_FILE_PATH.write() {
                    *guard = Some(writable_path);
                }
                if let Ok(mut kmsg) = KMSG_FILE.lock() {
                    *kmsg = None;
                }
                LOG_MODE.store(2, Ordering::Release);
            } else if std::path::Path::new("/dev/kmsg").exists() && std::process::id() == 1 {
                LOG_MODE.store(1, Ordering::Release);
            } else {
                if let Ok(mut kmsg) = KMSG_FILE.lock() {
                    *kmsg = None;
                }
                LOG_MODE.store(0, Ordering::Release);
            }
        }
        _ => {
            if let Ok(mut kmsg) = KMSG_FILE.lock() {
                *kmsg = None;
            }
            LOG_MODE.store(0, Ordering::Release); // stderr
        }
    }
}

fn resolve_writable_log_path(directory: &str) -> Option<String> {
    for dir in [directory, RAM_LOG_DIR] {
        if dir.is_empty() {
            continue;
        }
        let _ = std::fs::create_dir_all(dir);
        let path = format!("{dir}/rust-init.log");
        if std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .open(&path)
            .is_ok()
        {
            return Some(path);
        }
    }
    None
}

fn write_kmsg_or_stderr(msg: &str) {
    let line = format!("<6>rust-init: {msg}\n");
    if SHUTTING_DOWN.load(Ordering::Acquire) {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
            if f.write_all(line.as_bytes()).is_ok() {
                return;
            }
        }
        eprintln!("rust-init: {msg}");
        return;
    }

    if let Ok(mut guard) = KMSG_FILE.lock() {
        if guard.is_none() {
            *guard = std::fs::OpenOptions::new().write(true).open("/dev/kmsg").ok();
        }
        if let Some(ref mut f) = *guard {
            if f.write_all(line.as_bytes()).is_ok() {
                return;
            }
            // Descriptor became stale (e.g., /dev remounted); reopen once.
            *guard = std::fs::OpenOptions::new().write(true).open("/dev/kmsg").ok();
            if let Some(ref mut f2) = *guard {
                if f2.write_all(line.as_bytes()).is_ok() {
                    return;
                }
            }
            *guard = None;
        }
    }
    eprintln!("rust-init: {msg}");
}

pub fn log(msg: &str) {
    match LOG_MODE.load(Ordering::Acquire) {
        1 => write_kmsg_or_stderr(msg),
        2 => {
            let path = LOG_FILE_PATH.read().ok().and_then(|g| g.clone());
            if let Some(path) = path {
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o640)
                    .open(&path)
                {
                    let line = format!("{msg}\n");
                    let _ = f.write_all(line.as_bytes());
                    return;
                }
            }
            write_kmsg_or_stderr(msg);
        }
        _ => {
            eprintln!("rust-init: {msg}");
        }
    }
}
