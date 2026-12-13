/// Watchdog — single-threaded hardware watchdog keepalive + monotonic service watchdogs.
///
/// Both modes run directly inside PID 1's `poll(2)` event loop (ZERO background threads),
/// eliminating multithreaded `fork()`/`pre_exec` lock hazards while preserving strict
/// hardware reset protection if PID 1 ever hangs.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

const SERVICE_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(60);

struct HardwareWatchdog {
    device: std::fs::File,
    interval: Duration,
    next_pet: Instant,
    healthy: bool,
}

static HW_WATCHDOG: OnceLock<Mutex<Option<HardwareWatchdog>>> = OnceLock::new();

#[derive(Clone, Debug)]
struct WatchdogSeen {
    mtime: Option<SystemTime>,
    len: u64,
    last_activity: Instant,
}

static SERVICE_WATCHDOG_STATE: OnceLock<Mutex<HashMap<String, WatchdogSeen>>> = OnceLock::new();

fn seconds(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n| (10..=600).contains(n))
        .unwrap_or(default)
}

fn keepalive_interval(timeout_secs: i32) -> Duration {
    if timeout_secs > 0 {
        Duration::from_millis((timeout_secs as u64 * 1000 / 3).clamp(100, 15_000))
    } else {
        Duration::from_millis(1000)
    }
}

/// Arm `/dev/watchdog` without spawning any background thread.
/// PID 1's `poll(2)` loop calls `tick()` at `next_keepalive_ms()` intervals;
/// if the event loop ever stalls, `/dev/watchdog` stops receiving keepalives
/// and resets the hardware.
pub fn setup_hardware_watchdog() {
    if std::fs::read_to_string("/proc/cmdline")
        .is_ok_and(|s| s.split_whitespace().any(|a| a == "rust-init.watchdog=off"))
    {
        crate::logging::log("Watchdog explicitly disabled by kernel command line");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let mut device = match std::fs::OpenOptions::new().write(true).open("/dev/watchdog") {
            Ok(f) => f,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    crate::logging::log(&format!("WARNING: watchdog unavailable: {e}"));
                }
                return;
            }
        };
        let mut timeout = seconds("RUST_INIT_WATCHDOG_TIMEOUT", 60) as i32;
        // Linux watchdog UAPI ioctl numbers for ARM64 and amd64 (WDIOC_SETTIMEOUT / WDIOC_GETTIMEOUT).
        if crate::syscall::ioctl_ptr_mut(device.as_raw_fd(), 0xc004_5706, &mut timeout).is_err() {
            timeout = 0;
            let _ = crate::syscall::ioctl_ptr_mut(device.as_raw_fd(), 0x8004_5707, &mut timeout);
        }
        let interval = keepalive_interval(timeout);
        let healthy = device.write_all(b"1").is_ok();
        let now = Instant::now();
        crate::logging::log(&format!(
            "Watchdog armed (single-threaded): device timeout {timeout}s (0 means unknown), pet every {}ms",
            interval.as_millis()
        ));

        let slot = HW_WATCHDOG.get_or_init(|| Mutex::new(None));
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(HardwareWatchdog {
            device,
            interval,
            next_pet: now + interval,
            healthy,
        });
    }
}

/// Pet `/dev/watchdog` immediately (used right before unavoidable blocking syscalls
/// like `sync_filesystems()` during shutdown so the full hardware timeout window is fresh).
pub fn force_pet() {
    let Some(slot) = HW_WATCHDOG.get() else {
        return;
    };
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    let Some(ref mut wd) = *guard else {
        return;
    };
    if !wd.healthy {
        return;
    }
    let now = Instant::now();
    if let Err(e) = wd.device.write_all(b"1") {
        crate::logging::log(&format!("WATCHDOG: keepalive failed: {e}"));
        wd.healthy = false;
        return;
    }
    wd.next_pet = now + wd.interval;
}

/// Pet `/dev/watchdog` directly from PID 1's event loop whenever the keepalive interval elapses.
/// If a write fails, keeps the FD open without magic-close so the hardware driver resets us.
pub fn tick() {
    let Some(slot) = HW_WATCHDOG.get() else {
        return;
    };
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    let Some(ref mut wd) = *guard else {
        return;
    };
    if !wd.healthy {
        return;
    }
    let now = Instant::now();
    if now >= wd.next_pet {
        if let Err(e) = wd.device.write_all(b"1") {
            crate::logging::log(&format!("WATCHDOG: keepalive failed: {e}"));
            wd.healthy = false;
            return;
        }
        wd.next_pet = now + wd.interval;
    }
}

/// Return exact milliseconds until the next hardware watchdog keepalive is due,
/// or `None` when no hardware watchdog is armed (allowing indefinite `poll(2)` sleep).
pub fn next_keepalive_ms() -> Option<u64> {
    let slot = HW_WATCHDOG.get()?;
    let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    let wd = guard.as_ref()?;
    if !wd.healthy {
        return None;
    }
    let rem = wd
        .next_pet
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    Some(rem.max(10))
}

/// Evaluate monotonic service watchdog inactivity given `(mtime, len)` observations.
/// Immune to wall-clock jumps: only monotonic time elapsed since the last observed
/// metadata change triggers a timeout.
fn record_and_check_stale(
    tracker: &mut HashMap<String, WatchdogSeen>,
    name: &str,
    mtime: Option<SystemTime>,
    len: u64,
    now: Instant,
    timeout: Duration,
) -> Option<Duration> {
    let entry = tracker.entry(name.to_string()).or_insert_with(|| WatchdogSeen {
        mtime,
        len,
        last_activity: now,
    });
    if entry.mtime != mtime || entry.len != len {
        entry.mtime = mtime;
        entry.len = len;
        entry.last_activity = now;
        return None;
    }
    let idle = now.duration_since(entry.last_activity);
    if idle > timeout {
        entry.last_activity = now;
        Some(idle)
    } else {
        None
    }
}

/// Check per-service watchdog files under `/run/watchdog/<name>` using monotonic time.
pub fn check_service_watchdogs(
    services: &mut HashMap<String, crate::service::RunningService>,
) {
    let watchdog_dir = "/run/watchdog";
    let Ok(entries) = std::fs::read_dir(watchdog_dir) else {
        return;
    };

    let now = Instant::now();
    let state = SERVICE_WATCHDOG_STATE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut tracker = state.lock().unwrap_or_else(|e| e.into_inner());
    let mut seen_names = HashSet::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !crate::config::is_valid_service_name(&name) {
            continue;
        }
        seen_names.insert(name.clone());
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let mtime = meta.modified().ok();
        let len = meta.len();

        if let Some(idle) = record_and_check_stale(
            &mut tracker,
            &name,
            mtime,
            len,
            now,
            SERVICE_WATCHDOG_TIMEOUT,
        ) {
            if let Some(svc) = services.get(&name) {
                if let Some(pid) = svc.pid {
                    crate::logging::log(&format!(
                        "WATCHDOG: service '{}' (PID {}) not responding for {}s, killing",
                        name,
                        pid,
                        idle.as_secs()
                    ));
                    svc.send_kill_signal();
                }
            }
        }
    }

    tracker.retain(|k, _| seen_names.contains(k));
}

/// Returns true if any per-service watchdog files are currently registered.
pub fn has_service_watchdogs() -> bool {
    std::fs::read_dir("/run/watchdog")
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

/// Create the watchdog directory with explicit permissions
pub fn init_watchdog_dir() {
    let _ = std::fs::create_dir_all("/run/watchdog");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions("/run/watchdog", std::fs::Permissions::from_mode(0o755));
    }
}

#[cfg(test)]
mod tests {
    use super::{keepalive_interval, record_and_check_stale};
    use std::collections::HashMap;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    #[test]
    fn keepalive_interval_scales_within_bounds() {
        assert_eq!(keepalive_interval(60), Duration::from_secs(15));
        assert_eq!(keepalive_interval(9), Duration::from_secs(3));
        assert_eq!(keepalive_interval(0), Duration::from_secs(1));
    }

    #[test]
    fn service_watchdog_ignores_wall_clock_epoch_jumps() {
        let mut tracker = HashMap::new();
        let t0 = Instant::now();
        let ancient_wall_mtime = Some(UNIX_EPOCH + Duration::from_secs(1));

        assert!(
            record_and_check_stale(
                &mut tracker,
                "svc",
                ancient_wall_mtime,
                4,
                t0,
                Duration::from_secs(60),
            )
            .is_none()
        );
        assert!(
            record_and_check_stale(
                &mut tracker,
                "svc",
                ancient_wall_mtime,
                4,
                t0 + Duration::from_secs(30),
                Duration::from_secs(60),
            )
            .is_none()
        );
        let jumped_wall_mtime = Some(UNIX_EPOCH + Duration::from_secs(1_900_000_000));
        assert!(
            record_and_check_stale(
                &mut tracker,
                "svc",
                jumped_wall_mtime,
                4,
                t0 + Duration::from_secs(50),
                Duration::from_secs(60),
            )
            .is_none()
        );
        assert!(
            record_and_check_stale(
                &mut tracker,
                "svc",
                jumped_wall_mtime,
                4,
                t0 + Duration::from_secs(111),
                Duration::from_secs(60),
            )
            .is_some()
        );
    }
}
