//! Logging — write to kmsg (kernel log), file (with RAM fallback for RO rootfs), or stderr.
use crate::prelude::*;
use core::sync::atomic::{AtomicU8, Ordering};
use linux::sync::Mutex;
use linux::time::{Duration, Instant};

// 0=stderr, 1=kmsg, 2=file
static LOG_MODE: AtomicU8 = AtomicU8::new(0);
static LOG_FILE: Mutex<FileLog> = Mutex::new(FileLog {
    path: None,
    file: None,
});
static KMSG: Mutex<KernelLog> = Mutex::new(KernelLog {
    file: None,
    window: None,
    closed: false,
});

struct FileLog {
    path: Option<String>,
    file: Option<linux::fs::File>,
}

impl FileLog {
    fn write(&mut self, msg: &str) -> bool {
        let Some(ref path) = self.path else {
            return false;
        };
        let write_one = |f: &linux::fs::File| -> bool {
            let mut stack = [0u8; 512];
            if msg.len() < stack.len() {
                stack[..msg.len()].copy_from_slice(msg.as_bytes());
                stack[msg.len()] = b'\n';
                f.write_all(&stack[..=msg.len()]).is_ok()
            } else {
                f.write_all(msg.as_bytes()).is_ok() && f.write_all(b"\n").is_ok()
            }
        };
        if self.file.as_ref().is_some_and(write_one) {
            return true;
        }
        self.file = linux::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .open(path)
            .ok()
            .filter(write_one);
        self.file.is_some()
    }
}

struct KernelLog {
    file: Option<linux::fs::File>,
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
        let write = |file: &linux::fs::File| file.write_all(line.as_bytes()).is_ok();
        if self.file.as_ref().is_some_and(write) {
            return true;
        }
        // Open on first use or retry once after a stale descriptor.
        self.file = linux::fs::OpenOptions::new()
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
    if linux::fs::Path::new("/dev/kmsg").exists() && linux::process::id() == 1 {
        LOG_MODE.store(1, Ordering::Release);
    }
}

/// Drop cached `/dev/kmsg` and log file descriptors prior to unmount/shutdown so no open FD pins mounts.
pub fn release_for_shutdown() {
    let mut log = KMSG.lock();
    log.closed = true;
    log.file = None;
    LOG_FILE.lock().file = None;
}

/// [R5-03] Reconfigure logging target after config is loaded.
/// On read-only root filesystems where `directory` cannot be written, automatically
/// falls back to `/run/rust-init/log/rust-init.log` (RAM tmpfs), then `/dev/kmsg`/stderr.
pub fn reconfigure(target: &str, directory: &str) {
    let mode = match target {
        "kmsg" => 1,
        "file" => {
            if let Some((path, file)) = resolve_writable_log_path(directory) {
                let mut fl = LOG_FILE.lock();
                fl.path = Some(path);
                fl.file = Some(file);
                2
            } else {
                u8::from(linux::process::id() == 1 && linux::fs::Path::new("/dev/kmsg").exists())
            }
        }
        _ => 0,
    };
    LOG_MODE.store(mode, Ordering::Release);
    if mode != 1 {
        KMSG.lock().file = None;
    }
    if mode != 2 {
        LOG_FILE.lock().file = None;
    }
}

fn resolve_writable_log_path(directory: &str) -> Option<(String, linux::fs::File)> {
    for dir in [directory, RAM_LOG_DIR] {
        if dir.is_empty() {
            continue;
        }
        let _ = linux::fs::create_dir_all(dir);
        let path = format!("{dir}/rust-init.log");
        if let Ok(f) = linux::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .open(&path)
        {
            return Some((path, f));
        }
    }
    None
}

pub fn log(msg: &str) {
    let mode = LOG_MODE.load(Ordering::Acquire);
    if mode == 2 && LOG_FILE.lock().write(msg) {
        return;
    }
    if mode == 0 || !KMSG.lock().write(msg) {
        eprintln!("rust-init: {msg}");
    }
}

#[cfg(test)]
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
