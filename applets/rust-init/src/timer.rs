use crate::prelude::*;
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

pub use rustbox_init_core::parse_duration;
use linux::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use rustbox_init_core::TimerEntry as TimerConfig;
use rustbox_init_core::Wakeup;

#[derive(Debug)]
pub struct TimerEntry {
    pub config: TimerConfig,
    pub last_run: Option<Instant>,
}

pub struct TimerManager {
    timers: Vec<TimerEntry>,
    cron: crate::cron::Schedule,
    boot_time: Instant,
}

impl TimerManager {
    pub fn new() -> Self {
        let mut cron=crate::cron::Schedule::default();
        if linux::process::id()==1 {cron.reload()}
        Self {
            cron,
            timers: Vec::new(),
            boot_time: Instant::now(),
        }
    }

    pub fn add(&mut self, config: TimerConfig) {
        crate::logging::log(&format!("  Timer '{}' registered", config.name));
        self.timers.push(TimerEntry {
            config,
            last_run: None,
        });
    }

    /// Keep the last run of unchanged timers across reloads.
    pub fn sync_configs(&mut self, new_configs: Vec<TimerConfig>) {
        if linux::process::id()==1 {self.cron.reload()}
        let mut old: alloc::collections::BTreeMap<String, TimerEntry> = self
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
        let now = Instant::now();
        let uptime = now.duration_since(self.boot_time);
        self.timers.iter().filter_map(|entry| {
            match entry.config.wakeup(uptime, entry.last_run.map(|t| now.duration_since(t))) {
                Wakeup::InMillis(ms) => Some(ms),
                Wakeup::Calendar(_) => Some(15_000),
                Wakeup::Dormant => None,
            }
        }).chain(self.cron.delay()).min()
    }

    pub fn tick(&mut self) {
        self.cron.tick();
        let now = Instant::now();
        let uptime = now.duration_since(self.boot_time);
        for entry in &mut self.timers {
            let should_run = match entry.config.wakeup(uptime, entry.last_run.map(|t| now.duration_since(t))) {
                Wakeup::InMillis(ms) => ms == 0,
                Wakeup::Calendar(spec) => check_calendar(spec, entry.last_run),
                Wakeup::Dormant => false,
            };
            if should_run {
                crate::logging::log(&format!("  Timer '{}' firing", entry.config.name));
                run_timer(&entry.config);
                entry.last_run = Some(now);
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

    let mut cmd = linux::process::Command::new(&parts[0]);
    cmd.args(&parts[1..]);

    let need_creds = match crate::service::resolve_service_credentials(&config.user, "") {
        Ok(creds) => creds,
        Err(error) => {
            crate::logging::log(&format!("  Timer '{}': {error}", config.name));
            return;
        }
    };

    crate::syscall::ChildSetup { credentials: need_creds, ..Default::default() }.apply(&mut cmd);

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
        match crate::syscall::local_clock_hm() {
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
