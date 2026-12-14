//! Logging — write to kmsg (kernel log), file (with RAM fallback for RO rootfs), or stderr.
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

// 0=stderr, 1=kmsg, 2=file
static LOG_MODE: AtomicU8 = AtomicU8::new(0);
static LOG_FILE_PATH: RwLock<Option<String>> = RwLock::new(None);
static KMSG: Mutex<KernelLog> = Mutex::new(KernelLog {
    file: None,
    window: None,
    closed: false,
});

struct KernelLog {
    file: Option<std::fs::File>,
    window: Option<(Instant, u8)>,
    closed: bool,
}

impl KernelLog {
    // Linux can silently discard writes after ten records in five seconds.
    // Leave a second of slack for kernel ticks and route bursts to stderr.
    fn reserve(&mut self, now: Instant) -> bool {
        if self.closed {
            return false;
        }
        if let Some((start, count)) = &mut self.window {
            if now.duration_since(*start) < Duration::from_secs(6) {
                if *count >= 10 {
                    return false;
                }
                *count += 1;
                return true;
            }
        }
        self.window = Some((now, 1));
        true
    }

    fn write(&mut self, msg: &str) -> bool {
        if !self.reserve(Instant::now()) {
            return false;
        }
        let line = format!("<6>rust-init: {msg}\n");
        let write = |mut file: &std::fs::File| file.write_all(line.as_bytes()).is_ok();
        if self.file.as_ref().is_some_and(write) {
            return true;
        }
        // Open on first use or retry once after a stale descriptor.
        self.file = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/kmsg")
            .ok()
            .filter(write);
        self.file.is_some()
    }
}

const RAM_LOG_DIR: &str = "/run/rust-init/log";

pub fn init() {
    // Default to kmsg if /dev/kmsg exists (PID 1 mode), stderr otherwise
    if std::path::Path::new("/dev/kmsg").exists() && std::process::id() == 1 {
        LOG_MODE.store(1, Ordering::Release);
    }
}

/// Drop cached `/dev/kmsg` descriptor prior to unmount/shutdown so no open FD pins mounts.
pub fn release_for_shutdown() {
    if let Ok(mut log) = KMSG.lock() {
        log.closed = true;
        log.file = None;
    }
}

/// [R5-03] Reconfigure logging target after config is loaded.
/// On read-only root filesystems where `directory` cannot be written, automatically
/// falls back to `/run/rust-init/log/rust-init.log` (RAM tmpfs), then `/dev/kmsg`/stderr.
pub fn reconfigure(target: &str, directory: &str) {
    let mode = match target {
        "kmsg" => 1,
        "file" => {
            if let Some(path) = resolve_writable_log_path(directory) {
                if let Ok(mut guard) = LOG_FILE_PATH.write() {
                    *guard = Some(path);
                }
                2
            } else {
                u8::from(std::process::id() == 1 && std::path::Path::new("/dev/kmsg").exists())
            }
        }
        _ => 0,
    };
    LOG_MODE.store(mode, Ordering::Release);
    if mode != 1 {
        if let Ok(mut log) = KMSG.lock() {
            log.file = None;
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

pub fn log(msg: &str) {
    let mode = LOG_MODE.load(Ordering::Acquire);
    if mode == 2 {
        let path = LOG_FILE_PATH.read().ok().and_then(|g| g.clone());
        if let Some(path) = path {
            if std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o640)
                .open(path)
                .and_then(|mut f| f.write_all(format!("{msg}\n").as_bytes()))
                .is_ok()
            {
                return;
            }
        }
    }
    if mode == 0 || !KMSG.lock().is_ok_and(|mut log| log.write(msg)) {
        let _ = writeln!(std::io::stderr().lock(), "rust-init: {msg}");
    }
}

#[test]
fn kmsg_bursts_fall_back_until_the_next_window() {
    let mut log = KernelLog {
        file: None,
        window: None,
        closed: false,
    };
    let start = Instant::now();
    for _ in 0..10 {
        assert!(log.reserve(start));
    }
    assert!(!log.reserve(start + Duration::from_secs(5)));
    assert!(log.reserve(start + Duration::from_secs(6)));
    log.closed = true;
    assert!(!log.reserve(start + Duration::from_secs(12)));
}
