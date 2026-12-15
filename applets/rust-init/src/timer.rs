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
        if linux::process::id() == 1 {
            self.cron.reload();
        }
        let mut old = core::mem::take(&mut self.timers);
        for cfg in new_configs {
            if let Some(pos) = old.iter().position(|e| e.config.name == cfg.name) {
                let prev = old.swap_remove(pos);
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
                Wakeup::Calendar(spec) => calendar_delay_ms(spec, entry.last_run),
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

fn parse_calendar_spec(spec: &str) -> Option<(bool, u64, u64)> {
    let (local_time, clock) = if let Some(clock) = spec.strip_prefix("local:") {
        (true, clock)
    } else if let Some(clock) = spec.strip_prefix("utc:") {
        (false, clock)
    } else {
        (false, spec)
    };
    let (hour_s, min_s) = clock.split_once(':')?;
    let target_hour = hour_s.parse::<u64>().ok().filter(|&h| h < 24)?;
    let target_min = min_s.parse::<u64>().ok().filter(|&m| m < 60)?;
    Some((local_time, target_hour, target_min))
}

fn calendar_now_hms(local_time: bool) -> Option<(u64, u64, u64)> {
    if local_time {
        crate::syscall::local_clock_hms()
    } else {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let secs_today = now_secs % 86400;
        Some((secs_today / 3600, (secs_today % 3600) / 60, secs_today % 60))
    }
}

/// Exact delay in milliseconds until `spec` (`[utc:|local:]HH:MM`) next fires,
/// eliminating 15-second idle polling while respecting the 55-minute cooldown.
fn calendar_delay_ms(spec: &str, last_run: Option<Instant>) -> Option<u64> {
    let (local_time, th, tm) = parse_calendar_spec(spec)?;
    let (ch, cm, cs) = calendar_now_hms(local_time)?;
    let recently_ran = last_run.is_some_and(|last| last.elapsed() <= Duration::from_secs(55 * 60));
    if ch == th && cm == tm && !recently_ran {
        return Some(0);
    }
    let cur_sec = ch * 3600 + cm * 60 + cs;
    let tgt_sec = th * 3600 + tm * 60;
    let delta_sec = if tgt_sec > cur_sec {
        tgt_sec - cur_sec
    } else {
        86400 - (cur_sec - tgt_sec)
    };
    let ms = delta_sec.saturating_mul(1000);
    Some(if local_time { ms.min(3_600_000) } else { ms })
}

/// Check if a calendar spec matches the current time.
/// Supports:
///   HH:MM        -> UTC
///   utc:HH:MM    -> UTC
///   local:HH:MM  -> local timezone via libc localtime()
/// Hasn't been run in the last 55 minutes.
fn check_calendar(spec: &str, last_run: Option<Instant>) -> bool {
    let Some((local_time, target_hour, target_min)) = parse_calendar_spec(spec) else {
        return false;
    };
    let Some((current_hour, current_min, _)) = calendar_now_hms(local_time) else {
        return false;
    };
    if current_hour == target_hour && current_min == target_min {
        if let Some(last) = last_run {
            return last.elapsed() > Duration::from_secs(55 * 60);
        }
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{calendar_delay_ms, check_calendar, parse_duration};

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
        assert_eq!(calendar_delay_ms("bad", None), None);
        assert_eq!(calendar_delay_ms("25:00", None), None);
        assert!(calendar_delay_ms("03:00", None).is_some_and(|ms| ms <= 86_400_000));
        assert!(calendar_delay_ms("local:03:00", None).is_some_and(|ms| ms <= 3_600_000));
    }
}
