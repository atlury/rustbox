//! PID 1 policy and parsers. All external state and diagnostics are caller supplied.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod accounts;
#[cfg(target_os = "linux")]
pub mod fstab;
use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::time::Duration;

/// A missing nonblocking condition permits launch and manual restart but delays automatic retries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Gate {
    #[default]
    Ready,
    OptionalMissing,
    Blocked,
}

impl Gate {
    pub fn observe(&mut self, blocking: bool, met: bool) {
        if !met {
            if blocking {
                *self = Self::Blocked;
            } else if *self == Self::Ready {
                *self = Self::OptionalMissing;
            }
        }
    }

    pub fn can_start(self) -> bool {
        self != Self::Blocked
    }

    pub fn all_met(self) -> bool {
        self == Self::Ready
    }
}

#[derive(Debug, Default)]
pub struct Config {
    pub hostname: String,
    pub timezone: String,
    pub boot_mode: String, // auto, diskless, sys, erofs
    pub parallel: bool,    // parallel service startup within runlevels
    pub auto_reload: bool, // watch config for changes and reload automatically
    pub modules: Vec<String>,
    pub commit_include: Vec<String>,
    pub commit_exclude: Vec<String>,
    pub commit_media: String,
    pub commit_backup_limit: usize,
    pub log_target: String, // file, syslog, kmsg
    pub log_directory: String,
    pub services: Vec<ServiceConfig>,
    pub timers: Vec<TimerEntry>,
}

impl Config {
    /// Apply one file in precedence order. Markers must be sorted. The first
    /// enabled occurrence reserves the slot and the last defines its contents.
    pub fn apply_units(&mut self, file: Self, enabled: &[String]) {
        fn apply<T>(slots: &mut Vec<T>, units: Vec<T>, enabled: &[String], name: impl Fn(&T) -> &String) {
            for unit in units {
                let key = name(&unit);
                if enabled.binary_search(key).is_err() {
                    continue;
                }
                if let Some(slot) = slots.iter_mut().find(|old| name(old) == key) {
                    *slot = unit;
                } else {
                    slots.push(unit);
                }
            }
        }
        apply(&mut self.services, file.services, enabled, |s| &s.name);
        apply(&mut self.timers, file.timers, enabled, |t| &t.name);
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TimerEntry {
    pub name: String,
    pub exec: String,
    pub interval: Option<Duration>,
    pub calendar: String,
    pub on_boot: Option<Duration>,
    pub user: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    pub name: String,
    pub runlevel: String, // sysinit, boot, default
    pub exec: String,
    pub oneshot: bool,
    pub oneshot_timeout: Option<Duration>, // setup and oneshot, default 120 seconds
    pub restart: String, // always, on-failure, never
    pub depends: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub wants: Vec<String>,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
    pub user: String,
    pub group: String,
    pub env: Vec<(String, String)>,
    pub condition: Option<String>,
    pub memory_limit: Option<String>,
    pub cpu_limit: Option<String>,
    pub socket: Option<String>, // socket activation address (e.g. "0.0.0.0:8080")
    pub ready_cmd: Option<String>,
    pub restart_delay: u64, // seconds
    pub restart_max_delay: u64,
    pub tty: Option<String>, // controlling terminal ("/dev/tty1", "ttyS0", "auto")
    pub log_service: Option<String>, // supervised log target service (supports chains)
    pub service_dir: Option<String>, // working directory for script-directory services
    pub setup_exec: Option<String>, // optional setup executable run before exec
    pub finish_exec: Option<String>, // optional finish executable run after exec exits
    pub down_signal: Option<i32>, // custom stop signal (default SIGTERM)
    pub notification_fd: Option<i32>, // readiness notification pipe fd (>= 3)
    pub notify: bool,        // wait for NOTIFY_SOCKET READY=1 before dependents start
    pub disabled_by_default: bool, // `down` marker (supervised only on manual start)
}

/// Validate a service/unit name against traversal and shell/path metacharacters.
pub fn is_valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// Parse a stop signal specification (signal name such as `HUP`/`TERM`/`USR1` or numeric `1..=31`).
pub fn parse_down_signal(spec: &str) -> Option<i32> {
    let s = spec.trim();
    if s.is_empty() {
        return None;
    }
    match s {
        "TERM" | "SIGTERM" => Some(libc::SIGTERM),
        "HUP" | "SIGHUP" => Some(libc::SIGHUP),
        "INT" | "SIGINT" => Some(libc::SIGINT),
        "QUIT" | "SIGQUIT" => Some(libc::SIGQUIT),
        "KILL" | "SIGKILL" => Some(libc::SIGKILL),
        "USR1" | "SIGUSR1" => Some(libc::SIGUSR1),
        "USR2" | "SIGUSR2" => Some(libc::SIGUSR2),
        _ => s.parse::<i32>().ok().filter(|sig| (1..=31).contains(sig)),
    }
}

pub fn runlevel_rank(runlevel: &str) -> u8 {
    match runlevel {
        "sysinit" => 0,
        "boot" => 1,
        _ => 2,
    }
}

fn rank_to_runlevel(rank: u8) -> &'static str {
    match rank {
        0 => "sysinit",
        1 => "boot",
        _ => "default",
    }
}

/// Ensure every non-down, non-tty supervised logger starts in a runlevel at least as
/// early as its earliest producer so log pipes never fill and deadlock during early boot.
pub fn promote_logger_runlevels(services: &mut [ServiceConfig]) {
    let mut targets: Vec<_> = services
        .iter()
        .enumerate()
        .filter(|(_, s)| s.tty.is_none() && !s.disabled_by_default)
        .map(|(i, s)| (s.name.as_str(), i))
        .collect();
    targets.sort_unstable();
    let mut ranks: Vec<_> = services
        .iter()
        .map(|s| runlevel_rank(&s.runlevel))
        .collect();
    // Exhaust sysinit before boot. A logger joins the pending set only upon
    // promotion, so a cycle cannot keep the traversal alive.
    let mut pending = Vec::new();
    for rank in 0..2 {
        pending.extend(
            targets
                .iter()
                .filter_map(|&(_, i)| (ranks[i] == rank).then_some(i)),
        );
        while let Some(i) = pending.pop() {
            let name = services[i].log_service.as_deref().unwrap_or("LOG");
            let first = targets.partition_point(|&(n, _)| n < name);
            for &(n, j) in &targets[first..] {
                if n != name {
                    break;
                }
                if ranks[j] > rank {
                    ranks[j] = rank;
                    pending.push(j);
                }
            }
        }
    }
    for (svc, rank) in services.iter_mut().zip(ranks) {
        if rank < runlevel_rank(&svc.runlevel) {
            svc.runlevel = rank_to_runlevel(rank).into();
        }
    }
}

pub fn default_config() -> Config {
    Config {
        hostname: "localhost".into(),
        boot_mode: "auto".into(),
        parallel: true,
        log_target: "kmsg".into(),
        log_directory: "/var/log".into(),
        commit_include: vec!["/etc".into()],
        commit_backup_limit: 3,
        ..Default::default()
    }
}

pub fn parse_config(text: &str, mut warn: impl FnMut(core::fmt::Arguments<'_>)) -> Config {
    let mut cfg = default_config();

    let mut current_section = "";
    let mut current_service: Option<ServiceConfig> = None;
    let mut current_timer: Option<TimerEntry> = None;

    for line in text.lines() {
        let line = line.trim();

        // Skip comments and empty lines
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            if let Some(svc) = current_service.take().filter(|s| !s.name.is_empty()) {
                cfg.services.push(svc);
            }
            if let Some(timer) = current_timer.take().filter(|t| !t.name.is_empty()) {
                cfg.timers.push(timer);
            }
            current_section = match line {
                "[[service]]" => {
                    current_service = Some(ServiceConfig {
                        restart: "never".into(),
                        restart_delay: 1,
                        restart_max_delay: 60,
                        ..Default::default()
                    });
                    "service"
                }
                "[[timer]]" => {
                    current_timer = Some(TimerEntry::default());
                    "timer"
                }
                _ => {
                    let section = &line[1..line.len() - 1];
                    if section.contains(['[', ']']) {
                        warn(format_args!("WARNING: malformed section header: {line}"));
                        ""
                    } else {
                        section
                    }
                }
            };
            continue;
        }

        // Key = value pairs
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        // Strip one outer pair and decode the configuration layer once.
        // Shell quoting inside an exec argument belongs to parse_exec_argv.
        let raw = val.trim();
        let mut decoded = String::new();
        let val = if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            if inner.contains('\\') {
                let mut chars = inner.chars().peekable();
                while let Some(c) = chars.next() {
                    if c == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                        decoded.push(chars.next().unwrap());
                    } else {
                        decoded.push(c);
                    }
                }
                decoded.as_str()
            } else {
                inner
            }
        } else {
            raw
        };

        match current_section {
            "system" => match key {
                "hostname" => cfg.hostname = val.into(),
                "timezone" => cfg.timezone = val.into(),
                "boot_mode" => cfg.boot_mode = val.into(),
                "parallel" => cfg.parallel = val == "true",
                "auto_reload" => cfg.auto_reload = val == "true",
                _ => {}
            },
            "modules" if key == "load" => cfg.modules = parse_string_array(val),
            "commit" => match key {
                "include" => cfg.commit_include = parse_string_array(val),
                "exclude" => cfg.commit_exclude = parse_string_array(val),
                "media" => cfg.commit_media = val.into(),
                "backup_limit" => {
                    cfg.commit_backup_limit = val.parse().unwrap_or_else(|_| {
                        warn(format_args!(
                            "WARNING: invalid backup_limit '{}', using default 3",
                            val
                        ));
                        3
                    })
                }
                _ => {}
            },
            "logging" => match key {
                "target" => cfg.log_target = val.into(),
                "directory" => cfg.log_directory = val.into(),
                _ => {}
            },
            "service" => {
                if let Some(ref mut svc) = current_service {
                    match key {
                        "name" => svc.name = val.into(),
                        "runlevel" => svc.runlevel = val.into(),
                        "exec" => svc.exec = val.into(),
                        "oneshot" => svc.oneshot = val == "true",
                        "restart" => svc.restart = val.into(),
                        "depends" => svc.depends = parse_string_array(val),
                        "after" => svc.after = parse_string_array(val),
                        "before" => svc.before = parse_string_array(val),
                        "wants" => svc.wants = parse_string_array(val),
                        "requires" => svc.requires = parse_string_array(val),
                        "conflicts" => svc.conflicts = parse_string_array(val),
                        "user" => svc.user = val.into(),
                        "group" => svc.group = val.into(),
                        "condition" => svc.condition = Some(val.into()),
                        "memory_limit" => svc.memory_limit = Some(val.into()),
                        "cpu_limit" => svc.cpu_limit = Some(val.into()),
                        "socket" => svc.socket = Some(val.into()),
                        "ready_cmd" => svc.ready_cmd = Some(val.into()),
                        "tty" => {
                            svc.tty = if val.is_empty() {
                                None
                            } else {
                                Some(val.into())
                            }
                        }
                        "log_service" => {
                            svc.log_service = if val.is_empty() {
                                None
                            } else {
                                Some(val.into())
                            };
                        }
                        "setup_exec" => {
                            svc.setup_exec = if val.is_empty() {
                                None
                            } else {
                                Some(val.into())
                            };
                        }
                        "finish_exec" => {
                            svc.finish_exec = if val.is_empty() {
                                None
                            } else {
                                Some(val.into())
                            };
                        }
                        "down_signal" => {
                            svc.down_signal = parse_down_signal(val);
                            if svc.down_signal.is_none() {
                                warn(format_args!(
                                    "WARNING: invalid down_signal '{}', using SIGTERM",
                                    val
                                ));
                            }
                        }
                        "notification_fd" => {
                            svc.notification_fd =
                                val.parse::<i32>().ok().filter(|fd| *fd >= 3 && *fd <= 1024);
                            if svc.notification_fd.is_none() {
                                warn(format_args!(
                                    "WARNING: invalid notification_fd '{}' (must be 3..=1024)",
                                    val
                                ));
                            }
                        }
                        "notify" => svc.notify = val == "true",
                        "oneshot_timeout" => {
                            svc.oneshot_timeout = parse_duration(val)
                                .filter(|d| u32::try_from(d.as_secs()).is_ok());
                            if svc.oneshot_timeout.is_none() {
                                warn(format_args!("WARNING: invalid oneshot_timeout '{val}', using 120s"));
                            }
                        }
                        "restart_delay" => {
                            svc.restart_delay = val.parse().unwrap_or_else(|_| {
                                warn(format_args!(
                                    "WARNING: invalid restart_delay '{}', using default 1",
                                    val
                                ));
                                1
                            })
                        }
                        "restart_max_delay" => {
                            svc.restart_max_delay = val.parse().unwrap_or_else(|_| {
                                warn(format_args!(
                                    "WARNING: invalid restart_max_delay '{}', using default 60",
                                    val
                                ));
                                60
                            })
                        }
                        // [L-10] Handle env.KEY = "value" syntax
                        _ if key.starts_with("env.") => {
                            let env_key = &key[4..];
                            if !env_key.is_empty() {
                                match svc
                                    .env
                                    .binary_search_by(|(key, _)| key.as_str().cmp(env_key))
                                {
                                    Ok(i) => svc.env[i].1 = val.into(),
                                    Err(i) => svc.env.insert(i, (env_key.into(), val.into())),
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "timer" => {
                if let Some(ref mut t) = current_timer {
                    match key {
                        "name" => t.name = val.into(),
                        "exec" => t.exec = val.into(),
                        "interval" => t.interval = parse_duration(val),
                        "calendar" => t.calendar = val.into(),
                        "on_boot" => t.on_boot = parse_duration(val),
                        "user" => t.user = val.into(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(timer) = current_timer.filter(|t| !t.name.is_empty()) {
        cfg.timers.push(timer);
    }
    if let Some(svc) = current_service.filter(|s| !s.name.is_empty()) {
        cfg.services.push(svc);
    }

    // [M2] Reject any TOML service with an invalid/traversal/control-char name.
    cfg.services.retain(|svc| {
        if is_valid_service_name(&svc.name) {
            true
        } else {
            warn(format_args!(
                "WARNING: ignoring service with invalid name '{}'",
                svc.name
            ));
            false
        }
    });

    cfg
}

/// Parse a TOML-style array: ["a", "b", "c"]
/// [M-01] Note: does not handle commas inside quoted strings. Values with commas
/// should use multiple config lines instead of array syntax.
fn parse_string_array(val: &str) -> Vec<String> {
    let val = val.trim().trim_matches(|c| c == '[' || c == ']');
    val.split(',')
        .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Decode Linux waitpid(2) status into `(exit_code, term_sig)`.
pub fn decode_wait_status(status: i32) -> (i32, i32) {
    if (status & 0x7f) == 0 {
        ((status >> 8) & 0xff, 0)
    } else {
        let sig = status & 0x7f;
        (128 + sig, sig)
    }
}

pub fn parse_exec_argv(exec: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = exec.chars();
    let mut in_single = false;
    let mut in_double = false;
    let mut started = false;

    while let Some(ch) = chars.next() {
        match ch {
            '\'' if !in_double => {
                started = true;
                in_single = !in_single;
            }
            '"' if !in_single => {
                started = true;
                in_double = !in_double;
            }
            '\\' if !in_single => {
                started = true;
                if let Some(next) = chars.next() {
                    current.push(next);
                } else {
                    current.push('\\');
                }
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if started {
                    out.push(core::mem::take(&mut current));
                    started = false;
                }
            }
            _ => {
                started = true;
                current.push(ch);
            }
        }
    }

    if in_single || in_double {
        return Err("unterminated quote in exec".into());
    }

    if started {
        out.push(current);
    }

    Ok(out)
}

/// Parse a duration string: "5m", "1h", "30s", "1d"
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (num_s, multiplier) = match s.as_bytes().last()? {
        b'd' => (&s[..s.len() - 1], 86_400),
        b'h' => (&s[..s.len() - 1], 3_600),
        b'm' => (&s[..s.len() - 1], 60),
        b's' => (&s[..s.len() - 1], 1),
        _ => (s, 1),
    };

    num_s
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| n.checked_mul(multiplier))
        .map(Duration::from_secs)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Wakeup<'a> {
    InMillis(u64),
    Calendar(&'a str),
    Dormant,
}

/// Saturating exponential retry. Even a zero cap allows a one-second cooldown.
pub fn retry_seconds(previous: u64, cap: u64) -> u64 {
    previous.max(1).saturating_mul(2).min(cap.max(1))
}

/// Round up at the poll boundary without truncating long durations.
pub fn poll_millis(delay: Duration) -> u64 {
    delay.as_nanos().div_ceil(1_000_000).min(u64::MAX as u128) as u64
}

impl TimerEntry {
    /// One-shot timers take precedence. Periodic timers run immediately
    /// on registration. Round up positive delays to avoid early firing.
    pub fn wakeup(&self, uptime: Duration, since_last: Option<Duration>) -> Wakeup<'_> {
        let delay = if let Some(boot) = self.on_boot {
            if since_last.is_some() {
                return Wakeup::Dormant;
            }
            boot.saturating_sub(uptime)
        } else if let Some(interval) = self.interval {
            interval.saturating_sub(since_last.unwrap_or(interval))
        } else if !self.calendar.is_empty() {
            return Wakeup::Calendar(&self.calendar);
        } else {
            return Wakeup::Dormant;
        };
        Wakeup::InMillis(poll_millis(delay))
    }
}

/// Readiness is latched per registration. Status replaces the previous text
/// and valid PID requests are forwarded for runtime ownership checks.
#[derive(Default)]
pub struct Notification {
    pub ready: bool,
    pub status: Option<String>,
}

impl Notification {
    pub fn receive(&mut self, msg: &str) -> (bool, Option<u32>) {
        let was_ready = self.ready;
        let mut pid = None;
        for line in msg.lines() {
            if line == "READY=1" {
                self.ready = true;
            } else if let Some(value) = line.strip_prefix("STATUS=") {
                self.status = Some(value.chars().take(256).collect());
            } else if let Some(value) = line.strip_prefix("MAINPID=") {
                pid = value.trim().parse().ok().or(pid);
            }
        }
        (self.ready && !was_ready, pid)
    }
}
