/// Timer services — scheduled execution (cron replacement).
///
/// [[timer]]
/// name = "log-cleanup"
/// exec = "/usr/bin/find /var/log -name '*.log' -mtime +7 -delete"
/// interval = "1h"           # every hour
/// # OR
/// calendar = "03:00"        # daily at 3 AM
/// # OR
/// on_boot = "5m"            # 5 minutes after boot

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::os::raw::{c_char, c_int, c_long};

#[cfg(target_env = "musl")]
type TimeT = i64;
#[cfg(not(target_env = "musl"))]
type TimeT = c_long;

#[repr(C)]
struct Tm {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    tm_gmtoff: c_long,
    tm_zone: *const c_char,
}

unsafe extern "C" {
    fn time(t: *mut TimeT) -> TimeT;
    fn localtime_r(timep: *const TimeT, result: *mut Tm) -> *mut Tm;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerConfig {
    pub name: String,
    pub exec: String,
    pub interval: Option<Duration>,    // periodic
    pub calendar: Option<String>,       // daily at HH:MM
    pub on_boot: Option<Duration>,      // once, N after boot
    pub user: String,
}

#[derive(Debug)]
pub struct TimerEntry {
    pub config: TimerConfig,
    pub last_run: Option<Instant>,
    pub boot_run_done: bool,
}

pub struct TimerManager {
    timers: Vec<TimerEntry>,
    boot_time: Instant,
}

impl TimerManager {
    pub fn new() -> Self {
        Self {
            timers: Vec::new(),
            boot_time: Instant::now(),
        }
    }

    pub fn add(&mut self, config: TimerConfig) {
        crate::logging::log(&format!("  Timer '{}' registered", config.name));
        self.timers.push(TimerEntry {
            config,
            last_run: None,
            boot_run_done: false,
        });
    }

    /// Sync timer definitions on reload while preserving `boot_time`, `last_run`, and
    /// `boot_run_done` for unchanged timers so reloads do not re-fire `on_boot`/`interval` jobs.
    pub fn sync_configs(&mut self, new_configs: Vec<TimerConfig>) {
        let mut old: std::collections::HashMap<String, TimerEntry> = self
            .timers
            .drain(..)
            .map(|e| (e.config.name.clone(), e))
            .collect();

        for cfg in new_configs {
            if let Some(prev) = old.remove(&cfg.name) {
                if prev.config == cfg {
                    self.timers.push(prev);
                    continue;
                }
            }
            self.add(cfg);
        }
    }

    /// Compute monotonic milliseconds until the next timer could become due,
    /// or `None` if no timers are configured (enabling polling-free sleep).
    pub fn next_wakeup_ms(&self) -> Option<u64> {
        if self.timers.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut best: Option<u64> = None;

        for entry in &self.timers {
            let wait_ms = if let Some(on_boot) = entry.config.on_boot {
                if entry.boot_run_done {
                    continue;
                }
                let elapsed = now.duration_since(self.boot_time);
                on_boot.saturating_sub(elapsed).as_millis() as u64
            } else if let Some(interval) = entry.config.interval {
                match entry.last_run {
                    Some(last) => interval
                        .saturating_sub(now.duration_since(last))
                        .as_millis() as u64,
                    None => 0,
                }
            } else if entry.config.calendar.is_some() {
                15_000
            } else {
                continue;
            };

            best = Some(match best {
                Some(cur) => cur.min(wait_ms),
                None => wait_ms,
            });
        }

        best
    }

    /// Check all timers and run those that are due.
    /// Called from the supervision loop.
    pub fn tick(&mut self) {
        let now = Instant::now();

        for entry in &mut self.timers {
            let should_run = if let Some(on_boot) = entry.config.on_boot {
                // on_boot: run once after specified delay
                !entry.boot_run_done && now.duration_since(self.boot_time) >= on_boot
            } else if let Some(interval) = entry.config.interval {
                // interval: periodic
                match entry.last_run {
                    Some(last) => now.duration_since(last) >= interval,
                    None => true, // First run
                }
            } else if let Some(ref calendar) = entry.config.calendar {
                // calendar: daily at HH:MM
                check_calendar(calendar, entry.last_run)
            } else {
                false
            };

            if should_run {
                crate::logging::log(&format!("  Timer '{}' firing", entry.config.name));
                run_timer(&entry.config);
                entry.last_run = Some(now);
                if entry.config.on_boot.is_some() {
                    entry.boot_run_done = true;
                }
            }
        }
    }
}

/// [R4-05] Timer commands use spawn() not status() to avoid blocking the supervision loop.
/// Timer child processes are reaped by the normal reap_children() in the supervision loop.
fn run_timer(config: &TimerConfig) {
    let parts = match crate::service::parse_exec_argv(&config.exec) {
        Ok(parts) => parts,
        Err(e) => {
            crate::logging::log(&format!("  Timer '{}': invalid exec: {e}", config.name));
            return;
        }
    };
    if parts.is_empty() { return; }

    let mut cmd = std::process::Command::new(&parts[0]);
    cmd.args(&parts[1..]);

    let need_creds = if !config.user.is_empty() {
        match lookup_timer_uid_gid(&config.user) {
            Some(creds) => Some(creds),
            None => {
                crate::logging::log(&format!(
                    "  Timer '{}': unknown user '{}', refusing to run as root",
                    config.name, config.user
                ));
                return;
            }
        }
    } else {
        None
    };

    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            crate::syscall::reset_child_signals();
            let _ = crate::syscall::create_session();
            if let Some((uid, gid)) = need_creds {
                crate::syscall::drop_privileges(uid, gid)?;
            }
            Ok(())
        });
    }

    // [R4-05] spawn() instead of status() — don't block the supervision loop.
    // The child is reaped by reap_children() in the supervision loop.
    match cmd.spawn() {
        Ok(_child) => {} // Child runs independently, reaped later
        Err(e) => {
            crate::logging::log(&format!("  Timer '{}' spawn failed: {e}", config.name));
        }
    }
}

/// Check if a calendar spec matches the current time.
/// Supports:
///   HH:MM        -> UTC
///   utc:HH:MM    -> UTC
///   local:HH:MM  -> local timezone via libc localtime()
/// Hasn't been run in the last 55 minutes.
fn check_calendar(spec: &str, last_run: Option<Instant>) -> bool {
    let (local_time, clock) = if let Some(clock) = spec.strip_prefix("local:") {
        (true, clock)
    } else if let Some(clock) = spec.strip_prefix("utc:") {
        (false, clock)
    } else {
        (false, spec)
    };

    let Some((hour_s, min_s)) = clock.split_once(':') else { return false };
    let Ok(target_hour) = hour_s.parse::<u64>() else { return false };
    let Ok(target_min) = min_s.parse::<u64>() else { return false };

    let (current_hour, current_min) = if local_time {
        match local_clock_hm() {
            Some(hm) => hm,
            None => return false,
        }
    } else {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let secs_today = now_secs % 86400;
        (secs_today / 3600, (secs_today % 3600) / 60)
    };

    if current_hour == target_hour && current_min == target_min {
        // Don't run if we ran in the last 55 minutes
        if let Some(last) = last_run {
            return last.elapsed() > Duration::from_secs(55 * 60);
        }
        return true;
    }

    false
}

fn local_clock_hm() -> Option<(u64, u64)> {
    let mut now: TimeT = 0;
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 0,
        tm_mon: 0,
        tm_year: 0,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: std::ptr::null(),
    };
    unsafe {
        time(&mut now);
        if localtime_r(&now, &mut tm).is_null() {
            return None;
        }
    }
    Some((tm.tm_hour as u64, tm.tm_min as u64))
}

/// Parse a duration string: "5m", "1h", "30s", "1d"
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() { return None; }

    let (num_s, multiplier) = if s.ends_with('d') {
        (&s[..s.len()-1], 86400)
    } else if s.ends_with('h') {
        (&s[..s.len()-1], 3600)
    } else if s.ends_with('m') {
        (&s[..s.len()-1], 60)
    } else if s.ends_with('s') {
        (&s[..s.len()-1], 1)
    } else {
        (s, 1) // assume seconds
    };

    num_s
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| n.checked_mul(multiplier))
        .map(Duration::from_secs)
}

/// Look up UID and GID for timer user
fn lookup_timer_uid_gid(user: &str) -> Option<(u32, u32)> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 4 && fields[0] == user {
            let uid = fields[2].parse().ok()?;
            let gid = fields[3].parse().ok()?;
            return Some((uid, gid));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{check_calendar, parse_duration};

    #[test]
    fn parse_duration_handles_units() {
        assert_eq!(parse_duration("5m").map(|d| d.as_secs()), Some(300));
        assert_eq!(parse_duration("2h").map(|d| d.as_secs()), Some(7200));
        assert_eq!(parse_duration("0s"), None);
        assert_eq!(parse_duration("0"), None);
    }

    #[test]
    fn calendar_rejects_bad_specs() {
        assert!(!check_calendar("bad", None));
        assert!(!check_calendar("local:notatime", None));
    }
}
