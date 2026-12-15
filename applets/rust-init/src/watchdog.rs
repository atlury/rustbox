use crate::prelude::*;
/// Watchdog — single-threaded hardware watchdog keepalive + monotonic service watchdogs.
use linux::sync::Mutex;
use linux::time::{Duration, Instant, SystemTime};

const SERVICE_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(60);

struct HardwareWatchdog {
    device: linux::fs::File,
    interval: Duration,
    next_pet: Instant,
    healthy: bool,
}

static HW_WATCHDOG: Mutex<Option<HardwareWatchdog>> = Mutex::new(None);

#[derive(Clone, Debug)]
struct WatchdogSeen {
    mtime: Option<SystemTime>,
    len: u64,
    last_activity: Instant,
}

static SERVICE_WATCHDOG_STATE: Mutex<Vec<(String, WatchdogSeen)>> = Mutex::new(Vec::new());

fn seconds(name: &str, default: u64) -> u64 {
    linux::env_var(name)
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

pub fn setup_hardware_watchdog() {
    if crate::boot::kernel_cmdline()
        .split_whitespace()
        .any(|a| a == "rust-init.watchdog=off")
    {
        crate::logging::log("Watchdog explicitly disabled by kernel command line");
        return;
    }
    let device = match linux::fs::OpenOptions::new().write(true).open("/dev/watchdog") {
        Ok(f) => f,
        Err(e) => {
            if e.kind() != linux::io::ErrorKind::NotFound {
                crate::logging::log(&format!("WARNING: watchdog unavailable: {e}"));
            }
            return;
        }
    };
    let timeout = crate::syscall::watchdog_timeout(
        device.as_raw_fd(),
        seconds("RUST_INIT_WATCHDOG_TIMEOUT", 60) as i32,
    );
    let interval = keepalive_interval(timeout);
    let healthy = device.write_all(b"1").is_ok();
    let now = Instant::now();
    crate::logging::log(&format!(
        "Watchdog armed (single-threaded): device timeout {timeout}s (0 means unknown), pet every {}ms",
        interval.as_millis()
    ));
    *HW_WATCHDOG.lock() = Some(HardwareWatchdog {
        device,
        interval,
        next_pet: now + interval,
        healthy,
    });
}

fn pet_if_due(force: bool) {
    let mut guard = HW_WATCHDOG.lock();
    let Some(ref mut wd) = *guard else { return };
    if !wd.healthy {
        return;
    }
    let now = Instant::now();
    if force || now >= wd.next_pet {
        if let Err(e) = wd.device.write_all(b"1") {
            crate::logging::log(&format!("WATCHDOG: keepalive failed: {e}"));
            wd.healthy = false;
            return;
        }
        wd.next_pet = now + wd.interval;
    }
}

pub fn force_pet() { pet_if_due(true); }
pub fn tick() { pet_if_due(false); }

pub fn next_keepalive_ms() -> Option<u64> {
    let guard = HW_WATCHDOG.lock();
    let wd = guard.as_ref()?;
    if !wd.healthy {
        return None;
    }
    Some((wd.next_pet.duration_since(Instant::now()).as_millis() as u64).max(10))
}

fn record_and_check_stale(
    tracker: &mut Vec<(String, WatchdogSeen)>,
    name: &str,
    mtime: Option<SystemTime>,
    len: u64,
    now: Instant,
    timeout: Duration,
) -> Option<Duration> {
    let idx = match tracker.binary_search_by(|(k, _)| k.as_str().cmp(name)) {
        Ok(i) => i,
        Err(i) => {
            tracker.insert(
                i,
                (
                    name.to_string(),
                    WatchdogSeen { mtime, len, last_activity: now },
                ),
            );
            return None;
        }
    };
    let entry = &mut tracker[idx].1;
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

pub fn check_service_watchdogs<'a>(
    mut lookup: impl FnMut(&str) -> Option<&'a crate::service::RunningService>,
) -> bool {
    let Ok(entries) = linux::fs::read_dir("/run/watchdog") else {
        return false;
    };
    let now = Instant::now();
    let mut tracker = SERVICE_WATCHDOG_STATE.lock();
    let mut seen_names: Vec<String> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !crate::config::is_valid_service_name(&name) {
            continue;
        }
        if let Err(i) = seen_names.binary_search(&name) {
            seen_names.insert(i, name.clone());
        }
        let Ok(meta) = entry.metadata() else { continue };
        if let Some(idle) = record_and_check_stale(
            &mut tracker,
            &name,
            meta.modified().ok(),
            meta.len(),
            now,
            SERVICE_WATCHDOG_TIMEOUT,
        ) {
            if let Some(svc) = lookup(&name) {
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

    tracker.retain(|(k, _)| seen_names.binary_search(k).is_ok());
    !seen_names.is_empty()
}

pub fn has_service_watchdogs() -> bool {
    linux::fs::read_dir("/run/watchdog")
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

pub fn init_watchdog_dir() {
    let _ = linux::fs::create_dir_all("/run/watchdog");
    let _ = linux::fs::set_permissions("/run/watchdog", linux::fs::Permissions::from_mode(0o755));
}

#[cfg(test)]
mod tests {
    use super::{keepalive_interval, record_and_check_stale};
    use rustbox_init_abi::time::{Duration, Instant, UNIX_EPOCH};

    #[test]
    fn keepalive_interval_scales_within_bounds() {
        assert_eq!(keepalive_interval(60), Duration::from_secs(15));
        assert_eq!(keepalive_interval(9), Duration::from_secs(3));
        assert_eq!(keepalive_interval(0), Duration::from_secs(1));
    }

    #[test]
    fn service_watchdog_ignores_wall_clock_epoch_jumps() {
        let mut tracker = alloc::vec::Vec::new();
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
