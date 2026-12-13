/// Logging — write to kmsg (kernel log), file (with RAM fallback for RO rootfs), or stderr.
/// [R5-03] Supports reconfiguration after config load via reconfigure().

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU8, Ordering};

// 0=stderr, 1=kmsg, 2=file
static LOG_MODE: AtomicU8 = AtomicU8::new(0);
static LOG_FILE_PATH: RwLock<Option<String>> = RwLock::new(None);

const RAM_LOG_DIR: &str = "/run/rust-init/log";

pub fn init() {
    // Default to kmsg if /dev/kmsg exists (PID 1 mode), stderr otherwise
    if std::path::Path::new("/dev/kmsg").exists() && std::process::id() == 1 {
        LOG_MODE.store(1, Ordering::Release);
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
                LOG_MODE.store(2, Ordering::Release);
            } else if std::path::Path::new("/dev/kmsg").exists() && std::process::id() == 1 {
                LOG_MODE.store(1, Ordering::Release);
            } else {
                LOG_MODE.store(0, Ordering::Release);
            }
        }
        _ => LOG_MODE.store(0, Ordering::Release), // stderr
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

pub fn log(msg: &str) {
    match LOG_MODE.load(Ordering::Acquire) {
        1 => {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
                let _ = writeln!(f, "<6>rust-init: {msg}");
            } else {
                eprintln!("rust-init: {msg}");
            }
        }
        2 => {
            let path = LOG_FILE_PATH.read().ok().and_then(|g| g.clone());
            if let Some(path) = path {
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o640)
                    .open(&path)
                {
                    let _ = writeln!(f, "{msg}");
                    return;
                }
            }
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
                let _ = writeln!(f, "<6>rust-init: {msg}");
            } else {
                eprintln!("rust-init: {msg}");
            }
        }
        _ => {
            eprintln!("rust-init: {msg}");
        }
    }
}
