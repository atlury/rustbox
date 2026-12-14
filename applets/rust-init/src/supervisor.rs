use crate::prelude::*;
/// Process supervision — single-threaded, 100% event-driven `poll(2)` state machine.
///
/// Unifies boot scheduling, readiness-gated dependency resolution, socket activation,
/// persistent supervised log-pipe chains, async reload, and `SO_PEERCRED` request/reply
/// control IPC into one non-blocking loop with zero idle busy-waiting.

use crate::config::{ServiceConfig, is_valid_service_name, runlevel_rank};
use crate::service::{
    PendingAction, RunningService, ServicePhase, ServiceState, decode_wait_status,
    resolve_service_credentials,
};
use alloc::collections::{BTreeMap, BTreeSet};
use linux::RawFd;
use linux::time::{Duration, Instant, SystemTime};

/// Ordering/dependency timeout before force-starting or failing stuck `Pending` services.
const PARALLEL_DEP_TIMEOUT_SECS: u64 = 30;

/// Maximum depth for chained supervised log pipelines (`a -> b -> c`).
const MAX_LOG_CHAIN_DEPTH: usize = 16;

/// Maximum cumulative bytes read from a `notification-fd` pipe before closing (DoS bound).
const MAX_NOTIFY_PIPE_BYTES: usize = 4096;

/// Trigger directories for CLI → supervisor IPC fallback (all mode 0700, root only).
const SVC_STOP_DIR: &str = "/run/rust-init/svc-stop";
const SVC_START_DIR: &str = "/run/rust-init/svc-start";
const SVC_RESTART_DIR: &str = "/run/rust-init/svc-restart";
const STATUS_FILE: &str = "/run/rust-init/status";
const STATUS_TMP_FILE: &str = "/run/rust-init/.status.tmp";
const RELOAD_TRIGGER: &str = "/run/rust-init/reload";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct ServiceId(usize);

#[derive(Default)]
struct NameTable {
    pool: Vec<String>,
    // Sorted by name. Pool positions stay stable across insertions.
    ids: Vec<ServiceId>,
}

impl NameTable {
    fn intern(&mut self, name: &str) -> ServiceId {
        match self.ids.binary_search_by(|&id| self.get(id).cmp(name)) {
            Ok(i) => self.ids[i],
            Err(i) => {
                let id = ServiceId(self.pool.len());
                self.pool.push(String::from(name));
                self.ids.insert(i, id);
                id
            }
        }
    }

    fn get(&self, id: ServiceId) -> &str {
        &self.pool[id.0]
    }
}

// PIDs normally arrive in ascending order. Keep the small live set packed.
#[derive(Default)]
struct PidIndex(Vec<(u32, ServiceId)>);

impl PidIndex {
    fn insert(&mut self, pid: u32, id: ServiceId) {
        match self.0.binary_search_by_key(&pid, |p| p.0) {
            Ok(i) => self.0[i].1 = id,
            Err(i) => self.0.insert(i, (pid, id)),
        }
    }

    fn remove(&mut self, pid: u32) -> Option<ServiceId> {
        let i = self.0.binary_search_by_key(&pid, |p| p.0).ok()?;
        Some(self.0.remove(i).1)
    }
}

#[derive(Clone, Copy, Debug)]
enum PollTag {
    SelfPipe,
    TriggerInotify,
    ControlListener,
    ControlClient,
    SocketListener(ServiceId),
    NotifySocket(ServiceId),
    NotifyPipe(ServiceId),
}

pub struct Supervisor {
    services: BTreeMap<String, RunningService>,
    name_table: NameTable,
    pid_index: PidIndex,
    sockets: crate::socket::SocketManager,
    timers: crate::timer::TimerManager,
    notify: crate::notify::NotifyManager,
    ctl_server: Option<crate::signal::ControlServer>,
    ctl_dirty: bool,
    trigger_inotify_fd: Option<RawFd>,
    triggers_dirty: bool,
    watchdog_inotify: bool,
    has_watchdogs: bool,
    /// Persistent supervised log pipes keyed by target logger service name.
    /// Strictly bounded to at most 2 FDs per logger service; kept open across restarts.
    log_pipes: BTreeMap<String, (RawFd, RawFd)>,
    /// Maps producer service name -> target logger service name.
    logger_targets: BTreeMap<String, String>,
    /// Set of services that consume another service's output via stdin log pipe.
    logger_services: BTreeSet<String>,
    /// Reused pollfd buffers to minimize per-iteration runtime allocations.
    poll_fds: Vec<crate::syscall::PollFd>,
    poll_tags: Vec<PollTag>,
    next_order_index: usize,
    parallel: bool,
    boot_announced: bool,
    shutdown_requested: bool,
    config_path: String,
    config_fingerprint: Vec<(String, Option<SystemTime>)>,
    auto_reload: bool,
    status_dirty: bool,
    last_watchdog_check: Instant,
    last_condition_check: Instant,
    last_reload_check: Instant,
    last_logrotate_check: Instant,
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        if let Some(fd) = self.trigger_inotify_fd.take() {
            let _ = crate::syscall::close_fd(fd);
        }
        self.close_all_log_pipes();
    }
}

fn init_trigger_inotify() -> (Option<RawFd>, bool) {
    let Ok(fd) = crate::syscall::inotify_open_nonblock_cloexec() else {
        return (None, false);
    };
    for dir in ["/run/rust-init", SVC_STOP_DIR, SVC_START_DIR, SVC_RESTART_DIR] {
        if crate::syscall::inotify_watch_dir_triggers(fd, dir).is_err() {
            let _ = crate::syscall::close_fd(fd);
            return (None, false);
        }
    }
    let watching_wd = crate::syscall::inotify_watch_dir_triggers(fd, "/run/watchdog").is_ok();
    (Some(fd), watching_wd)
}

impl Supervisor {
    pub fn new() -> Self {
        for dir in [SVC_STOP_DIR, SVC_START_DIR, SVC_RESTART_DIR] {
            let _ = linux::fs::create_dir_all(dir);
            let _ = linux::fs::set_permissions(dir, linux::fs::Permissions::from_mode(0o700));
        }

        let (trigger_inotify_fd, watchdog_inotify) = init_trigger_inotify();
        let has_watchdogs = crate::watchdog::has_service_watchdogs();
        let now = Instant::now();
        let config_path = "/etc/init.toml".to_string();
        let config_fingerprint = compute_config_fingerprint(&config_path);
        Self {
            services: BTreeMap::new(),
            name_table: NameTable::default(),
            pid_index: PidIndex::default(),
            sockets: crate::socket::SocketManager::new(),
            timers: crate::timer::TimerManager::new(),
            notify: crate::notify::NotifyManager::new(),
            ctl_server: None,
            ctl_dirty: true,
            trigger_inotify_fd,
            triggers_dirty: true,
            watchdog_inotify,
            has_watchdogs,
            log_pipes: BTreeMap::new(),
            logger_targets: BTreeMap::new(),
            logger_services: BTreeSet::new(),
            poll_fds: Vec::with_capacity(32),
            poll_tags: Vec::with_capacity(32),
            next_order_index: 0,
            parallel: true,
            boot_announced: false,
            shutdown_requested: false,
            config_path,
            config_fingerprint,
            auto_reload: false,
            status_dirty: true,
            last_watchdog_check: now,
            last_condition_check: now,
            last_reload_check: now,
            last_logrotate_check: now,
        }
    }

    /// Bind `/run/rust-init/ctl.sock` for instant SO_PEERCRED request/reply CLI control.
    pub fn bind_control_socket(&mut self) {
        match crate::signal::ControlServer::bind() {
            Ok(srv) => {
                self.ctl_server = Some(srv);
                self.ctl_dirty = true;
            }
            Err(e) => crate::logging::log(&format!("  WARNING: control socket unavailable: {e}")),
        }
    }

    #[cfg(test)]
    pub(crate) fn bind_control_socket_at(&mut self, path: &str) -> Result<(), String> {
        self.ctl_server = Some(crate::signal::ControlServer::bind_at(path)?);
        self.ctl_dirty = true;
        Ok(())
    }

    pub fn set_auto_reload(&mut self, enabled: bool) {
        self.auto_reload = enabled;
    }

    #[cfg(test)]
    pub(crate) fn set_config_path(&mut self, path: &str) {
        self.config_path = path.to_string();
        self.config_fingerprint = compute_config_fingerprint(path);
    }

    pub fn add_timer(&mut self, config: crate::timer::TimerConfig) {
        self.timers.add(config);
    }

    fn alloc_order_index(&mut self) -> usize {
        let idx = self.next_order_index;
        self.next_order_index = self.next_order_index.saturating_add(1);
        idx
    }

    /// Register all boot services into the asynchronous DAG scheduler without blocking.
    pub fn schedule_boot(&mut self, services: &[ServiceConfig], parallel: bool) {
        self.parallel = parallel;
        self.boot_announced = false;
        self.configure_log_pipes(services);

        for svc in services {
            if self.services.contains_key(&svc.name) {
                crate::logging::log(&format!(
                    "  WARNING: duplicate service '{}', skipping",
                    svc.name
                ));
                continue;
            }
            self.register_scheduled_service(svc);
        }
        self.status_dirty = true;
    }

    fn register_scheduled_service(&mut self, svc: &ServiceConfig) {
        let order_index = self.alloc_order_index();

        if svc.disabled_by_default {
            let mut rs = RunningService::new(svc);
            rs.order_index = order_index;
            rs.state = ServiceState::Stopped;
            rs.manually_stopped = true;
            self.apply_log_fds(&mut rs);
            self.services.insert(svc.name.clone(), rs);
            crate::logging::log(&format!(
                "  Registered '{}' (down by default; use `rust-init start {}`)",
                svc.name, svc.name
            ));
            return;
        }

        if svc.socket.is_some() {
            self.register_socket_service_with_order(svc, order_index);
            return;
        }

        let mut rs = RunningService::new(svc);
        rs.order_index = order_index;
        rs.state = ServiceState::Pending;
        rs.manually_stopped = false;
        rs.dep_wait_since = None;
        self.apply_log_fds(&mut rs);
        self.services.insert(svc.name.clone(), rs);
    }

    /// Resolve per-service and default (`LOG`) logging targets, detect cycles and
    /// unstartable (`tty`/`down`/later-runlevel) loggers, and allocate persistent
    /// `O_CLOEXEC` pipes owned by PID 1 across restarts.
    pub fn configure_log_pipes(&mut self, all_services: &[ServiceConfig]) {
        let mut by_name: BTreeMap<&str, &ServiceConfig> = BTreeMap::new();
        for svc in all_services {
            by_name.insert(svc.name.as_str(), svc);
        }
        let has_default_log = by_name
            .get("LOG")
            .is_some_and(|log_svc| log_svc.tty.is_none() && !log_svc.disabled_by_default);

        let mut new_targets: BTreeMap<String, String> = BTreeMap::new();
        for svc in all_services {
            if svc.tty.is_some() {
                continue;
            }
            let raw_target = if let Some(ref explicit) = svc.log_service {
                if let Some(target_cfg) = by_name.get(explicit.as_str()) {
                    if target_cfg.tty.is_some() || target_cfg.disabled_by_default {
                        crate::logging::log(&format!(
                            "  WARNING: service '{}' cannot log to '{}' (tty or down-by-default); falling back to file log",
                            svc.name, explicit
                        ));
                        None
                    } else if runlevel_rank(&target_cfg.runlevel) > runlevel_rank(&svc.runlevel) {
                        crate::logging::log(&format!(
                            "  WARNING: service '{}' (runlevel '{}') cannot log to later-runlevel '{}'; falling back to file log",
                            svc.name, svc.runlevel, explicit
                        ));
                        None
                    } else {
                        Some(explicit.as_str())
                    }
                } else {
                    crate::logging::log(&format!(
                        "  WARNING: service '{}' references missing log_service '{}'",
                        svc.name, explicit
                    ));
                    None
                }
            } else if has_default_log && svc.name != "LOG" {
                let log_cfg = by_name["LOG"];
                if runlevel_rank(&log_cfg.runlevel) <= runlevel_rank(&svc.runlevel) {
                    Some("LOG")
                } else {
                    None
                }
            } else {
                None
            };

            let Some(target) = raw_target else {
                continue;
            };

            if has_log_cycle(&svc.name, target, &by_name, has_default_log) {
                crate::logging::log(&format!(
                    "  WARNING: ignoring cyclic log chain '{}' -> '{}'",
                    svc.name, target
                ));
                continue;
            }

            new_targets.insert(svc.name.clone(), target.to_string());
        }

        let new_loggers: BTreeSet<String> = new_targets.values().cloned().collect();

        for logger in &new_loggers {
            if !self.log_pipes.contains_key(logger) {
                match crate::syscall::pipe2_flags(crate::syscall::O_CLOEXEC) {
                    Ok((rd, wr)) => {
                        self.log_pipes.insert(logger.clone(), (rd, wr));
                    }
                    Err(e) => {
                        crate::logging::log(&format!(
                            "  WARNING: failed to create log pipe for '{logger}': {e}"
                        ));
                    }
                }
            }
        }

        self.logger_targets = new_targets;
        self.logger_services = new_loggers;
        self.prune_unused_log_pipes();

        for (name, svc) in &mut self.services {
            svc.log_in_fd = if self.logger_services.contains(name) {
                self.log_pipes.get(name).map(|(rd, _)| *rd)
            } else {
                None
            };
            svc.log_out_fd = self
                .logger_targets
                .get(name)
                .and_then(|target| self.log_pipes.get(target).map(|(_, wr)| *wr));
        }
    }

    /// Close write-ends and full pipes for any logger no longer referenced after reload.
    fn prune_unused_log_pipes(&mut self) {
        let stale: Vec<String> = self
            .log_pipes
            .keys()
            .filter(|name| !self.logger_services.contains(*name))
            .cloned()
            .collect();

        for name in stale {
            let logger_running = self
                .services
                .get(&name)
                .is_some_and(|s| s.pid.is_some());
            if !logger_running {
                if let Some((rd, wr)) = self.log_pipes.remove(&name) {
                    if rd >= 0 {
                        let _ = crate::syscall::close_fd(rd);
                    }
                    if wr >= 0 {
                        let _ = crate::syscall::close_fd(wr);
                    }
                }
            } else if let Some((_, wr)) = self.log_pipes.get_mut(&name) {
                // Close PID 1's write end immediately so an orphaned logger sees EOF when old producers exit.
                if *wr >= 0 {
                    let _ = crate::syscall::close_fd(*wr);
                    *wr = -1;
                }
            }
        }
    }

    fn apply_log_fds(&self, svc: &mut RunningService) {
        if self.logger_services.contains(&svc.config.name) {
            svc.log_in_fd = self.log_pipes.get(&svc.config.name).map(|(rd, _)| *rd);
        }
        if let Some(target) = self.logger_targets.get(&svc.config.name) {
            svc.log_out_fd = self.log_pipes.get(target).map(|(_, wr)| *wr);
        }
    }

    fn close_all_log_pipes(&mut self) {
        for (_, (rd, wr)) in core::mem::take(&mut self.log_pipes) {
            if rd >= 0 {
                let _ = crate::syscall::close_fd(rd);
            }
            if wr >= 0 {
                let _ = crate::syscall::close_fd(wr);
            }
        }
    }

    /// Release all supervisor-owned sockets and pipes before unmount/shutdown.
    fn release_fds_for_shutdown(&mut self) {
        if let Some(fd) = self.trigger_inotify_fd.take() {
            let _ = crate::syscall::close_fd(fd);
        }
        self.ctl_server = None;
        self.sockets.clear();
        self.notify.clear();
        self.close_all_log_pipes();
    }

    fn drain_trigger_inotify(&mut self) {
        let Some(fd) = self.trigger_inotify_fd else {
            return;
        };
        let mut buf = [0u8; 512];
        loop {
            match crate::syscall::read_raw(fd, &mut buf) {
                Ok(0) => {
                    let _ = crate::syscall::close_fd(fd);
                    self.trigger_inotify_fd = None;
                    self.watchdog_inotify = false;
                    self.triggers_dirty = true;
                    break;
                }
                Ok(_) => {
                    self.triggers_dirty = true;
                }
                Err(ref e) if e.kind() == linux::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    let _ = crate::syscall::close_fd(fd);
                    self.trigger_inotify_fd = None;
                    self.watchdog_inotify = false;
                    self.triggers_dirty = true;
                    break;
                }
            }
        }
    }

    /// Register a socket-activated service (starts on first incoming client connection).
    #[cfg(test)]
    pub fn register_socket_service(&mut self, config: &ServiceConfig) {
        let idx = self.alloc_order_index();
        self.register_socket_service_with_order(config, idx);
    }

    fn register_socket_service_with_order(&mut self, config: &ServiceConfig, order_index: usize) {
        if let Some(ref addr) = config.socket {
            match self.sockets.register(&config.name, addr) {
                Ok(()) => {
                    let mut svc = RunningService::new(config);
                    svc.order_index = order_index;
                    svc.state = ServiceState::Stopped;
                    self.apply_log_fds(&mut svc);
                    self.services.insert(config.name.clone(), svc);
                    self.status_dirty = true;
                }
                Err(e) => {
                    crate::logging::log(&format!(
                        "  ERROR: socket setup for '{}': {e}",
                        config.name
                    ));
                    let mut svc = RunningService::new(config);
                    svc.order_index = order_index;
                    svc.state = ServiceState::Failed;
                    self.services.insert(config.name.clone(), svc);
                    self.status_dirty = true;
                }
            }
        }
    }

    /// Unified launch path for DAG starts, socket activation, and manual `start`/`restart`.
    fn launch_registered_service(&mut self, name: &str) -> Result<(), String> {
        let Some(service) = self.services.get(name) else {
            return Err(format!("unknown service '{name}'"));
        };
        if !service.conditions.current.can_start() {
            return Err(format!("conditions unmet for '{name}'"));
        }
        let cfg = &service.config;
        if let Some(conflict) = self.find_active_conflict(cfg) {
            if let Some(svc) = self.services.get_mut(name) {
                svc.state = ServiceState::Failed;
                svc.dep_wait_since = None;
            }
            self.status_dirty = true;
            return Err(format!("'{name}' conflicts with active service '{conflict}'"));
        }

        // Wire socket listener FD if socket-activated (whether triggered by poll or manual start).
        let listen_fd = if cfg.socket.is_some() {
            let _ = self.sockets.mark_triggered(name);
            self.sockets.get_listener_fd(name)
        } else {
            None
        };

        let owner = resolve_service_credentials(&cfg.user, &cfg.group)
            .ok()
            .flatten();
        let notify_sock =
            if cfg.notify || cfg.ready_cmd.is_some() || cfg.restart.as_str() == "always" {
                self.notify.register(&cfg.name, owner).ok()
            } else {
                None
            };

        let log_in = if self.logger_services.contains(name) {
            self.log_pipes.get(name).map(|(rd, _)| *rd)
        } else {
            None
        };
        let log_out = self
            .logger_targets
            .get(name)
            .and_then(|target| self.log_pipes.get(target).map(|(_, wr)| *wr));

        let svc_id = self.name_table.intern(name);
        let Some(svc) = self.services.get_mut(name) else {
            return Err(format!("unknown service '{name}'"));
        };
        if matches!(svc.pending_action, PendingAction::Restart) {
            svc.pending_action = PendingAction::None;
            svc.current_delay = svc.config.restart_delay;
        }
        svc.listen_fd = listen_fd;
        svc.log_in_fd = log_in;
        svc.log_out_fd = log_out;
        if let Some(sock_path) = notify_sock {
            svc.notify_socket = Some(sock_path);
        }
        svc.manually_stopped = false;
        svc.dep_wait_since = None;

        match svc.start() {
            Ok(()) => {
                if let Some(pid) = svc.pid {
                    self.pid_index.insert(pid, svc_id);
                }
                self.status_dirty = true;
                Ok(())
            }
            Err(e) => {
                if svc.config.socket.is_some() {
                    self.sockets.reset_with_backoff(name, svc.increase_delay());
                }
                if svc.state != ServiceState::Starting {
                    self.notify.unregister(name);
                }
                self.status_dirty = true;
                Err(e)
            }
        }
    }

    /// Convenience helper (used by tests) to register and start a single service directly.
    #[cfg(test)]
    pub fn start_service(&mut self, config: &ServiceConfig) {
        if let Err(e) = self.validate_hard_requirements(config) {
            crate::logging::log(&format!("  ERROR: {e}"));
            return;
        }
        if self.services.contains_key(&config.name) {
            return;
        }
        let mut rs = RunningService::new(config);
        rs.order_index = self.alloc_order_index();
        rs.state = ServiceState::Pending;
        rs.manually_stopped = false;
        self.apply_log_fds(&mut rs);
        self.services.insert(config.name.clone(), rs);
        if let Err(e) = self.launch_registered_service(&config.name) {
            crate::logging::log(&format!("  ERROR: {e}"));
        }
    }

    /// Drive all active deadlines and advance the asynchronous dependency DAG to a fixed point.
    /// Completely non-blocking: resolves arbitrarily deep ready chains in a single wakeup.
    pub(crate) fn advance_dag(&mut self) {
        let now = Instant::now();

        // 1. Escalate overdue stop deadlines (`Stopping` -> `SIGKILL`) and start/readiness deadlines.
        let mut kill_stop_expired = Vec::new();
        let mut timeout_oneshot = Vec::new();
        let mut timeout_readiness = Vec::new();

        for (name, svc) in &self.services {
            if svc.state == ServiceState::Stopping && svc.pid.is_some() {
                if svc.stop_deadline.is_some_and(|d| now >= d) {
                    kill_stop_expired.push(name.clone());
                }
            }
            if svc.state == ServiceState::Starting && svc.pid.is_some() {
                if svc.start_deadline.is_some_and(|d| now >= d) {
                    if svc.config.oneshot || svc.phase == ServicePhase::Setup {
                        timeout_oneshot.push(name.clone());
                    } else if svc.requires_readiness_signal() && !svc.ready {
                        timeout_readiness.push(name.clone());
                    }
                }
            }
        }

        for name in kill_stop_expired {
            if let Some(svc) = self.services.get_mut(&name) {
                if let Some(pid) = svc.pid {
                    crate::logging::log(&format!(
                        "  Stop timeout expired for '{name}' (PID {pid}); sending SIGKILL"
                    ));
                    svc.send_kill_signal();
                }
                svc.stop_deadline = None;
            }
        }

        for name in timeout_oneshot {
            if let Some(svc) = self.services.get_mut(&name) {
                crate::logging::log(&format!(
                    "  WARNING: oneshot/setup '{name}' timed out; sending SIGKILL"
                ));
                svc.state = ServiceState::Failed;
                svc.start_deadline = None;
                svc.send_kill_signal();
                self.status_dirty = true;
            }
        }

        for name in timeout_readiness {
            if let Some(svc) = self.services.get_mut(&name) {
                crate::logging::log(&format!(
                    "  WARNING: readiness timeout for '{name}'; promoting to Running"
                ));
                svc.close_notify_pipe();
                svc.mark_ready();
                self.status_dirty = true;
            }
        }

        // 2. Fixed-point evaluation of `Pending` services so multi-hop ready chains
        //    (even in reverse alphabetical order) launch immediately on the same tick.
        //    Fast-exit once no runnable `Pending` services remain (zero steady-state overhead).
        if self
            .services
            .values()
            .any(|s| s.state == ServiceState::Pending && !s.manually_stopped)
        {
            let mut reverse_before: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (name, other) in &self.services {
                for target in &other.config.before {
                    if self.services.contains_key(target) {
                        reverse_before
                            .entry(target.clone())
                            .or_default()
                            .push(name.clone());
                    }
                }
            }

        let max_passes = self.services.len().max(1);
        let mut pending_entries: Vec<((u8, usize, usize), String)> = Vec::new();
        for _ in 0..max_passes {
            pending_entries.clear();
            let mut rank_starting = [false; 3];
            let mut sysinit_pending_can_start = 0usize;
            let mut sysinit_starting = false;
            let mut boot_oneshot_pending_can_start = 0usize;
            let mut boot_oneshot_starting = false;

            for (name, s) in &self.services {
                let r = runlevel_rank(&s.config.runlevel);
                let r_idx = (r as usize).min(2);
                let active_starting = s.state == ServiceState::Starting && s.pid.is_some();
                if active_starting {
                    rank_starting[r_idx] = true;
                }
                let runnable = !s.manually_stopped && s.conditions.current.can_start();
                if r == 0 && runnable {
                    if s.state == ServiceState::Pending {
                        sysinit_pending_can_start += 1;
                    } else if active_starting {
                        sysinit_starting = true;
                    }
                } else if r == 1 && runnable {
                    if s.state == ServiceState::Pending
                        && (s.config.oneshot || s.config.setup_exec.is_some())
                    {
                        boot_oneshot_pending_can_start += 1;
                    } else if active_starting
                        && (s.config.oneshot || s.phase == ServicePhase::Setup)
                    {
                        boot_oneshot_starting = true;
                    }
                }
                if s.state == ServiceState::Pending && !s.manually_stopped {
                    let unmet_wants = self.unmet_wants_in_dag(name);
                    pending_entries.push(((r, unmet_wants, s.order_index), name.clone()));
                }
            }

            if pending_entries.is_empty() {
                break;
            }

            pending_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

            let mut progressed = false;

            for ((rank, _, _), name) in pending_entries.drain(..) {
                let Some(svc) = self.services.get(&name) else { continue };
                if !svc.conditions.current.can_start() {
                    if let Some(svc) = self.services.get_mut(&name) {
                        svc.dep_wait_since = None;
                    }
                    continue;
                }
                let cfg = &svc.config;
                let r_idx = (rank as usize).min(2);
                let was_boot_oneshot_pending =
                    rank == 1 && (cfg.oneshot || cfg.setup_exec.is_some());

                // Runlevel barriers:
                // - `sysinit` (rank 0) runs sequentially in declaration order inside the async loop
                //   so mounts/mdev/hwclock never race, while ctl.sock/signals remain 100% live.
                // - `boot` (rank 1) waits for active `sysinit` services.
                // - `default` (rank 2) waits for `sysinit` + `boot` oneshots/setups (never slow `boot` daemons!).
                if rank == 0 && rank_starting[0] {
                    continue;
                }
                if rank >= 1 && (sysinit_pending_can_start > 0 || sysinit_starting) {
                    continue;
                }
                if rank >= 2 && (boot_oneshot_pending_can_start > 0 || boot_oneshot_starting) {
                    continue;
                }
                if !self.parallel && rank > 0 && rank_starting[r_idx] {
                    continue;
                }

                // Fail fast on missing / failed / stopped hard dependencies.
                if let Some(reason) = self.check_hard_dep_failure(cfg) {
                    crate::logging::log(&format!("  ERROR: service '{name}': {reason}"));
                    if let Some(svc) = self.services.get_mut(&name) {
                        svc.state = ServiceState::Failed;
                        svc.dep_wait_since = None;
                    }
                    if rank == 0 {
                        sysinit_pending_can_start = sysinit_pending_can_start.saturating_sub(1);
                    } else if was_boot_oneshot_pending {
                        boot_oneshot_pending_can_start =
                            boot_oneshot_pending_can_start.saturating_sub(1);
                    }
                    self.status_dirty = true;
                    progressed = true;
                    continue;
                }

                let hard_ready = cfg
                    .depends
                    .iter()
                    .chain(&cfg.requires)
                    .all(|dep| self.is_dep_ready(dep));

                if !hard_ready {
                    // While a hard dependency is still actively Starting (oneshot/setup/readiness),
                    // do NOT time out the dependent before the dependency's own deadline fires.
                    let any_dep_starting = cfg
                        .depends
                        .iter()
                        .chain(&cfg.requires)
                        .any(|dep| self.is_dep_actively_starting(dep));
                    if any_dep_starting {
                        if let Some(svc) = self.services.get_mut(&name) {
                            svc.dep_wait_since = None;
                        }
                        continue;
                    }

                    let wait_start = self
                        .services
                        .get_mut(&name)
                        .map(|s| *s.dep_wait_since.get_or_insert(now))
                        .unwrap_or(now);
                    if now.duration_since(wait_start)
                        >= Duration::from_secs(PARALLEL_DEP_TIMEOUT_SECS)
                    {
                        crate::logging::log(&format!(
                            "  ERROR: service '{name}': required dependencies timed out"
                        ));
                        if let Some(svc) = self.services.get_mut(&name) {
                            svc.state = ServiceState::Failed;
                            svc.dep_wait_since = None;
                        }
                        if rank == 0 {
                            sysinit_pending_can_start =
                                sysinit_pending_can_start.saturating_sub(1);
                        } else if was_boot_oneshot_pending {
                            boot_oneshot_pending_can_start =
                                boot_oneshot_pending_can_start.saturating_sub(1);
                        }
                        self.status_dirty = true;
                        progressed = true;
                    }
                    continue;
                }

                // Ordering constraints (`after`, `before`, `log_service`).
                let order_ready = self
                    .dag_ordering_dependencies(cfg, &reverse_before)
                    .all(|dep| self.is_ordering_dep_settled(dep));

                if !order_ready {
                    let wait_start = self
                        .services
                        .get_mut(&name)
                        .map(|s| *s.dep_wait_since.get_or_insert(now))
                        .unwrap_or(now);
                    if now.duration_since(wait_start)
                        < Duration::from_secs(PARALLEL_DEP_TIMEOUT_SECS)
                    {
                        continue;
                    }
                    let mut unmet = Vec::new();
                    for d in
                        self.dag_ordering_dependencies(&self.services[&name].config, &reverse_before)
                    {
                        if !self.is_ordering_dep_settled(d) && !unmet.contains(&d) {
                            unmet.push(d);
                        }
                    }
                    crate::logging::log(&format!(
                        "  WARNING: starting '{name}' with unmet ordering constraints after timeout: {unmet:?}"
                    ));
                }

                // Ready to launch asynchronously!
                if let Err(e) = self.launch_registered_service(&name) {
                    crate::logging::log(&format!("  ERROR: {e}"));
                }
                if let Some(svc) = self.services.get(&name) {
                    if svc.state != ServiceState::Pending {
                        if rank == 0 {
                            sysinit_pending_can_start =
                                sysinit_pending_can_start.saturating_sub(1);
                        } else if was_boot_oneshot_pending {
                            boot_oneshot_pending_can_start =
                                boot_oneshot_pending_can_start.saturating_sub(1);
                        }
                    }
                    if svc.state == ServiceState::Starting && svc.pid.is_some() {
                        rank_starting[r_idx] = true;
                        if rank == 0 && !svc.manually_stopped && svc.conditions.current.can_start()
                        {
                            sysinit_starting = true;
                        } else if rank == 1
                            && !svc.manually_stopped
                            && svc.conditions.current.can_start()
                            && (svc.config.oneshot || svc.phase == ServicePhase::Setup)
                        {
                            boot_oneshot_starting = true;
                        }
                    }
                }
                progressed = true;
            }

            if !progressed {
                break;
            }
        }
        }

        // 3. Announce boot completion once no runnable (condition-met) Pending services remain.
        if !self.boot_announced && !self.services.is_empty() {
            let any_runnable_pending = self.services.values().any(|s| {
                s.state == ServiceState::Pending
                    && !s.manually_stopped
                    && s.conditions.current.can_start()
            });
            if !any_runnable_pending {
                self.boot_announced = true;
                crate::logging::log("All initial services scheduled.");
            }
        }
    }

    fn is_dep_actively_starting(&self, dep: &str) -> bool {
        self.services
            .get(dep)
            .is_some_and(|svc| svc.state == ServiceState::Starting && svc.pid.is_some())
    }

    fn is_dep_ready(&self, dep: &str) -> bool {
        self.services.get(dep).is_some_and(|svc| {
            (svc.state == ServiceState::Running && svc.ready)
                || svc.state == ServiceState::Oneshot
                || (svc.config.socket.is_some()
                    && svc.state == ServiceState::Stopped
                    && !svc.manually_stopped)
        })
    }

    fn is_ordering_dep_settled(&self, dep: &str) -> bool {
        match self.services.get(dep) {
            None => true,
            Some(svc) => {
                !matches!(svc.state, ServiceState::Pending | ServiceState::Starting)
                    || (svc.state == ServiceState::Starting && svc.pid.is_none())
                    || (svc.state == ServiceState::Pending && !svc.conditions.current.can_start())
            }
        }
    }

    fn check_hard_dep_failure(&self, cfg: &ServiceConfig) -> Option<String> {
        for dep in cfg.depends.iter().chain(&cfg.requires) {
            let Some(dep_svc) = self.services.get(dep) else {
                return Some(format!("required dependency '{dep}' is not defined"));
            };
            if dep_svc.state == ServiceState::Failed {
                return Some(format!("required dependency '{dep}' failed"));
            }
            if dep_svc.state == ServiceState::Stopped && dep_svc.config.socket.is_none() {
                return Some(format!("required dependency '{dep}' is stopped"));
            }
        }
        None
    }

    fn dag_ordering_dependencies<'a>(
        &'a self,
        cfg: &'a ServiceConfig,
        reverse_before: &'a BTreeMap<String, Vec<String>>,
    ) -> impl Iterator<Item = &'a String> {
        cfg.after
            .iter()
            .chain(self.logger_targets.get(&cfg.name))
            .chain(reverse_before.get(&cfg.name).into_iter().flatten())
    }

    fn unmet_wants_in_dag(&self, name: &str) -> usize {
        let Some(svc) = self.services.get(name) else {
            return 0;
        };
        svc.config
            .wants
            .iter()
            .filter(|w| self.services.contains_key(w.as_str()) && !self.is_dep_ready(w))
            .count()
    }

    #[cfg(test)]
    fn validate_hard_requirements(&self, config: &ServiceConfig) -> Result<(), String> {
        for dep in config.depends.iter().chain(&config.requires) {
            if !self.is_dep_ready(dep) {
                return Err(format!(
                    "service '{}': required dependency '{}' is not active",
                    config.name, dep
                ));
            }
        }
        Ok(())
    }

    fn find_active_conflict(&self, config: &ServiceConfig) -> Option<String> {
        let is_active = |svc: &RunningService| {
            matches!(
                svc.state,
                ServiceState::Running | ServiceState::Starting | ServiceState::Oneshot
            )
        };
        if let Some(found) = config
            .conflicts
            .iter()
            .find(|name| self.services.get(*name).is_some_and(is_active))
        {
            return Some(found.clone());
        }
        self.services.iter().find_map(|(name, svc)| {
            (name != &config.name
                && is_active(svc)
                && svc.config.conflicts.iter().any(|c| c == &config.name))
            .then(|| name.clone())
        })
    }

    /// [C-01, H-07] Non-blocking waitpid(-1, WNOHANG) loop reaping ALL exited children
    /// and orphaned grandchildren, driving Setup -> Run -> Finish and async reload transitions.
    pub(crate) fn reap_children(&mut self) -> bool {
        let mut reaped_any = false;
        loop {
            let mut status: i32 = 0;
            let result = match crate::syscall::wait_for_pid(-1, &mut status, crate::syscall::WNOHANG) {
                Ok(pid) => pid,
                Err(e) if e.kind() == linux::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            if result <= 0 {
                break;
            }
            reaped_any = true;

            let pid = result as u32;
            let (exit_code, term_sig) = decode_wait_status(status);

            let service_id = self.pid_index.remove(pid).filter(|&id| {
                self.services
                    .get(self.name_table.get(id))
                    .is_some_and(|svc| svc.pid == Some(pid))
            });

            if let Some(id) = service_id {
                let name = String::from(self.name_table.get(id));
                self.status_dirty = true;
                self.handle_service_process_exit(&name, exit_code, term_sig);
            }
        }
        reaped_any
    }

    fn handle_service_process_exit(&mut self, name: &str, exit_code: i32, term_sig: i32) {
        let Some(phase) = self.services.get(name).map(|s| s.phase) else {
            return;
        };
        let svc_id = self.name_table.intern(name);

        match phase {
            ServicePhase::Setup => {
                let mut should_finalize = None;
                if let Some(svc) = self.services.get_mut(name) {
                    svc.pid = None;
                    svc.start_deadline = None;
                    if exit_code == 0 {
                        if svc.config.exec.is_empty()
                            || svc.manually_stopped
                            || self.shutdown_requested
                            || !matches!(svc.pending_action, PendingAction::None)
                        {
                            should_finalize = Some(0);
                        } else {
                            match svc.start_run() {
                                Ok(()) => {
                                    if let Some(new_pid) = svc.pid {
                                        self.pid_index.insert(new_pid, svc_id);
                                    }
                                }
                                Err(e) => {
                                    crate::logging::log(&format!("  ERROR: {e}"));
                                    // If start_run() already scheduled backoff retry, do not double-count in handle_exit().
                                    if svc.state != ServiceState::Starting {
                                        should_finalize = Some(1);
                                    }
                                }
                            }
                        }
                    } else {
                        crate::logging::log(&format!(
                            "  Service '{name}' setup exited with status {exit_code}"
                        ));
                        should_finalize = Some(exit_code);
                    }
                }
                if let Some(code) = should_finalize {
                    self.finalize_service_exit(name, code);
                }
            }
            ServicePhase::Run => {
                let mut launched_finish = false;
                if let Some(svc) = self.services.get_mut(name) {
                    svc.close_notify_pipe();
                    svc.last_exit_code = exit_code;
                    svc.last_term_sig = term_sig;
                    svc.pid = None;
                    svc.start_deadline = None;

                    let skip_finish = self.shutdown_requested
                        || matches!(
                            svc.pending_action,
                            PendingAction::Remove | PendingAction::Replace(_)
                        );
                    if svc.config.finish_exec.is_some() && !skip_finish {
                        match svc.start_finish(exit_code, term_sig) {
                            Ok(true) => {
                                launched_finish = true;
                                if let Some(new_pid) = svc.pid {
                                    self.pid_index.insert(new_pid, svc_id);
                                }
                            }
                            Ok(false) => {}
                            Err(e) => crate::logging::log(&format!("  WARNING: {e}")),
                        }
                    }
                }
                if !launched_finish {
                    self.finalize_service_exit(name, exit_code);
                }
            }
            ServicePhase::Finish => {
                if let Some(svc) = self.services.get_mut(name) {
                    svc.pid = None;
                }
                let final_code = self
                    .services
                    .get(name)
                    .map(|s| s.last_exit_code)
                    .unwrap_or(exit_code);
                self.finalize_service_exit(name, final_code);
            }
        }
    }

    fn finalize_service_exit(&mut self, name: &str, exit_code: i32) {
        let pending_action = self
            .services
            .get_mut(name)
            .map(|s| {
                if matches!(
                    s.pending_action,
                    PendingAction::Remove | PendingAction::Replace(_)
                ) {
                    core::mem::replace(&mut s.pending_action, PendingAction::None)
                } else {
                    PendingAction::None
                }
            })
            .unwrap_or(PendingAction::None);

        match pending_action {
            PendingAction::Remove => {
                self.cleanup_removed_service(name);
                self.prune_unused_log_pipes();
                return;
            }
            PendingAction::Replace(new_cfg) => {
                self.cleanup_removed_service(name);
                self.register_scheduled_service(&new_cfg);
                self.prune_unused_log_pipes();
                self.status_dirty = true;
                return;
            }
            PendingAction::None | PendingAction::Restart | PendingAction::RecheckConditions => {}
        }

        let Some(svc) = self.services.get_mut(name) else { return };
        let ran_long = svc.last_start.elapsed() >= Duration::from_secs(1);
        let recheck = matches!(svc.pending_action, PendingAction::RecheckConditions);
        let should_restart = svc.handle_exit(exit_code);
        if svc.config.socket.is_some() && !svc.manually_stopped && !should_restart
            && (recheck || exit_code == 0 || svc.config.restart != "never")
        {
            let delay = if recheck || ran_long && exit_code == 0 {
                Duration::ZERO
            } else {
                svc.increase_delay()
            };
            self.sockets.reset_with_backoff(name, delay);
        }
        if !should_restart {
            self.notify.unregister(name);
        }
        self.prune_unused_log_pipes();
    }

    fn cleanup_removed_service(&mut self, name: &str) {
        let _ = linux::fs::remove_file(format!("/run/{name}.pid"));
        crate::cgroup::cleanup_cgroup(name);
        self.sockets.unregister(name);
        self.notify.unregister(name);
        if let Some(removed) = self.services.remove(name) {
            if let Some(pid) = removed.pid {
                self.pid_index.remove(pid);
            }
        }
        self.prune_unused_log_pipes();
        self.status_dirty = true;
    }

    fn apply_notify_events(&mut self, events: Vec<crate::notify::NotifyEvent>) {
        let self_pid = linux::process::id();
        for event in events {
            if let Some(pid) = event.main_pid {
                if pid <= 2 || pid > i32::MAX as u32 || pid == self_pid {
                    crate::logging::log(&format!(
                        "  WARNING: rejecting unsafe MAINPID={} for '{}'",
                        pid, event.service_name
                    ));
                    continue;
                }
                let owned_by_other = self
                    .services
                    .iter()
                    .any(|(n, s)| n != &event.service_name && s.pid == Some(pid));
                if owned_by_other {
                    crate::logging::log(&format!(
                        "  WARNING: rejecting MAINPID={} for '{}' (already owned by another service)",
                        pid, event.service_name
                    ));
                    continue;
                }
                let svc_id = self.name_table.intern(&event.service_name);
                let Some(svc) = self.services.get_mut(&event.service_name) else { continue };
                if !can_adopt(svc, pid) {
                    crate::logging::log(&format!("  Rejecting MAINPID={pid} for '{}'", event.service_name));
                    continue;
                }
                if svc.pid != Some(pid) {
                    if let Some(old_pid) = svc.pid {
                        self.pid_index.remove(old_pid);
                    }
                    svc.pid = Some(pid);
                    self.pid_index.insert(pid, svc_id);
                    svc.adopted_mainpid = true;
                    self.status_dirty = true;
                    let pid_path = format!("/run/{}.pid", svc.config.name);
                    let _ = linux::fs::remove_file(&pid_path);
                    let _ = linux::fs::OpenOptions::new().create_new(true).write(true)
                        .open(&pid_path).and_then(|f| {
                            f.write_all(pid.to_string().as_bytes())
                        });
                    crate::logging::log(&format!("  Service '{}' adopted MAINPID {pid}", event.service_name));
                }
            }
            if event.ready {
                if let Some(svc) = self.services.get_mut(&event.service_name) {
                    svc.mark_ready();
                    self.status_dirty = true;
                }
            }
        }
    }

    /// Read readiness notifications from `notification-fd` pipes (cumulatively bounded).
    pub(crate) fn poll_notify_pipe(&mut self, name: &str) {
        let Some((rd_fd, mut cumulative)) = self
            .services
            .get(name)
            .and_then(|s| s.notify_pipe_rd.map(|fd| (fd, s.notify_pipe_bytes)))
        else {
            return;
        };

        let mut buf = [0u8; 64];
        let mut saw_newline = false;
        let mut saw_eof_or_err = false;

        while cumulative < MAX_NOTIFY_PIPE_BYTES {
            match crate::syscall::read_raw(rd_fd, &mut buf) {
                Ok(0) => {
                    saw_eof_or_err = true;
                    break;
                }
                Ok(n) => {
                    cumulative = cumulative.saturating_add(n);
                    if buf[..n].contains(&b'\n') {
                        saw_newline = true;
                        break;
                    }
                }
                Err(ref e) if e.kind() == linux::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    saw_eof_or_err = true;
                    break;
                }
            }
        }

        if let Some(svc) = self.services.get_mut(name) {
            svc.notify_pipe_bytes = cumulative;
        }

        if saw_newline {
            if let Some(svc) = self.services.get_mut(name) {
                svc.mark_ready();
                svc.close_notify_pipe();
            }
            self.status_dirty = true;
            crate::logging::log(&format!("  Service '{name}' is ready (notification-fd)"));
        } else if saw_eof_or_err || cumulative >= MAX_NOTIFY_PIPE_BYTES {
            if cumulative >= MAX_NOTIFY_PIPE_BYTES {
                crate::logging::log(&format!(
                    "  WARNING: closing flooded notification-fd for '{name}' (> {MAX_NOTIFY_PIPE_BYTES} bytes without newline)"
                ));
            }
            if let Some(svc) = self.services.get_mut(name) {
                svc.close_notify_pipe();
            }
        }
    }

    /// Run one non-blocking supervision cycle (reaping, control IPC, SIGHUP/reload,
    /// DAG advancement, restarts, conditions, timers, watchdogs, and status flush).
    pub(crate) fn step_once(&mut self) {
        crate::signal::drain_selfpipe();

        // 1. Hardware watchdog keepalive (single-threaded).
        crate::watchdog::tick();

        // 2. Reap ALL exited children / orphaned grandchildren immediately.
        self.reap_children();

        // 3. Process instant SO_PEERCRED request/reply control commands.
        if self.ctl_dirty {
            self.poll_control_server();
        }

        // 4. Process fallback trigger files (via single inotify fd when available) + SIGHUP/config reload.
        self.drain_trigger_inotify();
        let check_fs_triggers = self.trigger_inotify_fd.is_none() || self.triggers_dirty;
        if check_fs_triggers {
            self.triggers_dirty = false;
            self.poll_service_triggers();
            if self.watchdog_inotify {
                self.has_watchdogs = crate::watchdog::has_service_watchdogs();
            }
        }
        let now = Instant::now();
        let sighup = crate::signal::reload_requested();
        if sighup
            || (self.auto_reload
                && now.duration_since(self.last_reload_check) >= Duration::from_secs(2))
            || (check_fs_triggers && linux::fs::Path::new(RELOAD_TRIGGER).exists())
        {
            self.last_reload_check = now;
            self.check_reload(sighup);
        }

        // 5. Advance asynchronous boot/reload DAG to fixed point.
        self.advance_dag();

        // 6. Restart crashed/restarting services whose backoff elapsed.
        self.process_pending_restarts();

        // 7. Periodic service watchdogs (every 5s, skipped completely when inotify knows /run/watchdog is empty).
        if (!self.watchdog_inotify || self.has_watchdogs)
            && now.duration_since(self.last_watchdog_check) >= Duration::from_secs(5)
        {
            self.last_watchdog_check = now;
            self.has_watchdogs = crate::watchdog::check_service_watchdogs(&mut self.services);
        }

        // 8. Timers & monotonic log rotation (every 5m).
        self.timers.tick();
        if now.duration_since(self.last_logrotate_check) >= Duration::from_secs(300) {
            self.last_logrotate_check = now;
            crate::logrotate::check_rotation();
        }

        // 9. Dynamic runtime conditions (skip polling when only static cmdline/ conditions exist).
        if now.duration_since(self.last_condition_check) >= Duration::from_secs(1)
            && self.services.values().any(|s| s.conditions.dynamic())
        {
            self.last_condition_check = now;
            self.poll_conditions();
            self.advance_dag();
        }

        // 10. Flush status file ONLY when state actually changed.
        if self.status_dirty {
            self.write_status();
            self.status_dirty = false;
        }
    }

    /// The unified single-threaded event-driven `poll(2)` loop — entered immediately after
    /// minimal virtual mounts and never returns (invokes `perform_pid1_shutdown` on exit).
    pub fn supervision_loop(&mut self) -> ! {
        if self.ctl_server.is_none() {
            self.bind_control_socket();
        }

        loop {
            self.step_once();

            if crate::signal::shutdown_requested() {
                self.shutdown_requested = true;
                crate::logging::log("Shutdown requested. Stopping services...");
                self.stop_all();
                self.release_fds_for_shutdown();
                let reboot = crate::signal::reboot_requested();
                crate::shutdown::perform_pid1_shutdown(reboot);
            }

            if crate::signal::commit_requested() {
                crate::logging::log("Commit requested (trigger); spawning async commit.");
                let _ = spawn_commit_child();
            }

            self.poll_once();
        }
    }

    /// Build the `poll(2)` descriptor set in reused buffers, sleep until an event or exact
    /// monotonic deadline arrives (`-1` when completely idle), and dispatch ready FDs.
    pub(crate) fn poll_once(&mut self) {
        self.poll_fds.clear();
        self.poll_tags.clear();

        if let Some(rd) = crate::signal::selfpipe_read_fd() {
            self.poll_fds.push(crate::syscall::PollFd {
                fd: rd,
                events: crate::syscall::POLLIN,
                revents: 0,
            });
            self.poll_tags.push(PollTag::SelfPipe);
        }

        if let Some(ifd) = self.trigger_inotify_fd {
            self.poll_fds.push(crate::syscall::PollFd {
                fd: ifd,
                events: crate::syscall::POLLIN,
                revents: 0,
            });
            self.poll_tags.push(PollTag::TriggerInotify);
        }

        if let Some(ref ctl) = self.ctl_server {
            if ctl.listener_ready_for_poll() {
                self.poll_fds.push(crate::syscall::PollFd {
                    fd: ctl.listener_fd(),
                    events: crate::syscall::POLLIN,
                    revents: 0,
                });
                self.poll_tags.push(PollTag::ControlListener);
            }

            for client_fd in ctl.client_fds() {
                self.poll_fds.push(crate::syscall::PollFd {
                    fd: client_fd,
                    events: crate::syscall::POLLIN,
                    revents: 0,
                });
                self.poll_tags.push(PollTag::ControlClient);
            }
        }

        let cooldown = self.sockets.prepare_poll(Instant::now(), |name, fd| {
            let id = self.name_table.intern(name);
            self.poll_fds.push(crate::syscall::PollFd {
                fd,
                events: crate::syscall::POLLIN,
                revents: 0,
            });
            self.poll_tags.push(PollTag::SocketListener(id));
        });

        for (name, fd) in self.notify.poll_fds() {
            let id = self.name_table.intern(name);
            self.poll_fds.push(crate::syscall::PollFd {
                fd,
                events: crate::syscall::POLLIN,
                revents: 0,
            });
            self.poll_tags.push(PollTag::NotifySocket(id));
        }

        for (name, svc) in &self.services {
            if let Some(fd) = svc.notify_pipe_rd {
                let id = self.name_table.intern(name);
                self.poll_fds.push(crate::syscall::PollFd {
                    fd,
                    events: crate::syscall::POLLIN,
                    revents: 0,
                });
                self.poll_tags.push(PollTag::NotifyPipe(id));
            }
        }

        let timeout_ms = self.next_poll_timeout_ms(cooldown);
        if self.poll_fds.is_empty() {
            let sleep_ms = if timeout_ms < 0 { 1000 } else { timeout_ms.clamp(10, 1000) };
            linux::time::sleep(Duration::from_millis(sleep_ms as u64));
            return;
        }

        self.ctl_dirty = self
            .ctl_server
            .as_ref()
            .is_some_and(|ctl| !ctl.listener_ready_for_poll());

        let ready = match crate::syscall::poll_fds(&mut self.poll_fds, timeout_ms) {
            Ok(n) => n,
            Err(_) => {
                self.ctl_dirty = true;
                return; // EINTR — loop immediately reaps/checks signals
            }
        };

        if ready <= 0 {
            if let Some(ref mut ctl) = self.ctl_server {
                ctl.expire_idle_clients();
                if !ctl.listener_ready_for_poll() || ctl.has_clients() {
                    self.ctl_dirty = true;
                }
            }
            return;
        }

        let err_mask = crate::syscall::POLLERR | crate::syscall::POLLHUP | crate::syscall::POLLNVAL;
        let mut reset_selfpipe = false;
        let mut rebind_ctl = false;
        let mut accept_ctl = false;
        let mut notifications = Vec::new();
        let mut broken_notify: Vec<ServiceId> = Vec::new();
        let mut ready_sockets: Vec<ServiceId> = Vec::new();
        let mut broken_sockets: Vec<ServiceId> = Vec::new();
        let mut ready_notify_pipes: Vec<ServiceId> = Vec::new();

        for (pfd, &tag) in self.poll_fds.iter().zip(self.poll_tags.iter()) {
            if pfd.revents == 0 {
                continue;
            }
            let has_in = (pfd.revents & crate::syscall::POLLIN) != 0;
            let has_err = (pfd.revents & err_mask) != 0;
            match tag {
                PollTag::SelfPipe => {
                    if has_err && !has_in {
                        reset_selfpipe = true;
                    }
                }
                PollTag::TriggerInotify => {
                    if has_in || has_err {
                        self.triggers_dirty = true;
                    }
                }
                PollTag::ControlListener => {
                    if has_in {
                        accept_ctl = true;
                        self.ctl_dirty = true;
                    } else if has_err {
                        rebind_ctl = true;
                    }
                }
                PollTag::ControlClient => {
                    self.ctl_dirty = true;
                }
                PollTag::SocketListener(id) => {
                    if has_in {
                        ready_sockets.push(id);
                    } else if has_err {
                        broken_sockets.push(id);
                    }
                }
                PollTag::NotifySocket(id) => {
                    if has_in {
                        self.notify.drain(self.name_table.get(id), &mut notifications);
                    } else if has_err {
                        broken_notify.push(id);
                    }
                }
                PollTag::NotifyPipe(id) => {
                    if has_in || has_err {
                        ready_notify_pipes.push(id);
                    }
                }
            }
        }

        if reset_selfpipe {
            crate::logging::log("  WARNING: self-pipe error detected; recreating self-pipe");
            crate::signal::reset_selfpipe();
        }
        if rebind_ctl {
            crate::logging::log("  WARNING: control socket error detected; rebinding");
            self.ctl_server = None;
            self.bind_control_socket();
        } else if accept_ctl {
            if let Some(ref mut ctl) = self.ctl_server {
                ctl.accept_pending();
            }
        }
        for id in broken_notify {
            let name = self.name_table.get(id);
            crate::logging::log(&format!("  WARNING: closing broken notify socket for '{name}'"));
            self.notify.unregister(name);
        }
        for id in broken_sockets {
            let name = self.name_table.get(id);
            crate::logging::log(&format!("  WARNING: closing broken listener socket for '{name}'"));
            self.sockets.unregister(name);
        }

        if !notifications.is_empty() {
            self.apply_notify_events(notifications);
        }

        for id in ready_notify_pipes {
            let name = String::from(self.name_table.get(id));
            self.poll_notify_pipe(&name);
        }

        for id in ready_sockets {
            let name = String::from(self.name_table.get(id));
            let eligible = self.services.get(&name).is_some_and(|svc| {
                svc.pid.is_none() && !svc.manually_stopped && svc.conditions.current.can_start()
            });
            if !eligible {
                self.sockets.reset_with_backoff(&name, Duration::from_secs(2));
                continue;
            }
            if let Err(e) = self.launch_registered_service(&name) {
                crate::logging::log(&format!("  Socket activation failed for {name}: {e}"));
            }
        }
    }

    /// Compute the exact monotonic wait timeout (ms) until the next deadline, or `-1`
    /// (indefinite sleep, zero wakeups) when the system is completely idle.
    fn next_poll_timeout_ms(&self, cooldown: Option<u64>) -> i32 {
        let now = Instant::now();
        let mut wait_ms: Option<u64> = None;
        let mut clamp = |ms: u64| {
            wait_ms = Some(wait_ms.map_or(ms, |cur| cur.min(ms)));
        };

        let mut any_file_logged_running = false;

        // 1. Active per-service deadlines.
        for svc in self.services.values() {
            if svc.conditions.dynamic() {
                clamp(1_000);
            }
            if svc.pid.is_some() && svc.config.tty.is_none() && svc.log_out_fd.is_none() {
                any_file_logged_running = true;
            }
            if let Some(rem) = svc.retry_in_ms(now) {
                clamp(rem.max(10));
            }
            if svc.state == ServiceState::Starting {
                if let Some(d) = svc.start_deadline {
                    clamp((d.duration_since(now).as_millis() as u64).max(10));
                }
            }
            if svc.state == ServiceState::Stopping {
                if let Some(d) = svc.stop_deadline {
                    clamp((d.duration_since(now).as_millis() as u64).max(10));
                }
            }
            if svc.state == ServiceState::Pending {
                if let Some(since) = svc.dep_wait_since {
                    let dep_deadline = since + Duration::from_secs(PARALLEL_DEP_TIMEOUT_SECS);
                    clamp((dep_deadline.duration_since(now).as_millis() as u64).max(10));
                }
            }
        }

        // 2. Open control clients or accept-flood cooldown; fallback trigger check if ctl_server failed to bind.
        if let Some(ref ctl) = self.ctl_server {
            if let Some(ms) = ctl.next_timeout_ms() {
                clamp(ms);
            }
        } else if linux::process::id() == 1 {
            clamp(1_000);
        }

        // 3. Socket cooldowns, timers, hardware watchdog keepalive.
        if let Some(sock_cd) = cooldown {
            clamp(sock_cd.max(10));
        }
        if let Some(timer_ms) = self.timers.next_wakeup_ms() {
            clamp(timer_ms.max(10));
        }
        if let Some(wd_ms) = crate::watchdog::next_keepalive_ms() {
            clamp(wd_ms);
        }

        // 4. Optional periodic monitors (only wake if actively needed).
        if self.auto_reload {
            clamp(2_000);
        }
        if if self.watchdog_inotify {
            self.has_watchdogs
        } else {
            crate::watchdog::has_service_watchdogs()
        } {
            clamp(5_000);
        }
        if any_file_logged_running {
            let next_rot = self.last_logrotate_check + Duration::from_secs(300);
            clamp((next_rot.duration_since(now).as_millis() as u64).max(1000));
        }

        match wait_ms {
            Some(ms) => ms.min(i32::MAX as u64) as i32,
            None => -1,
        }
    }

    fn poll_control_server(&mut self) {
        let reqs = match self.ctl_server {
            Some(ref mut ctl) => {
                ctl.accept_pending();
                ctl.collect_ready_requests()
            }
            None => return,
        };
        for req in reqs {
            self.dispatch_control_request(req);
        }
    }

    fn dispatch_control_request(&mut self, req: crate::signal::ControlRequest) {
        let cmd = req.cmd.clone();
        let mut parts = cmd.split_whitespace();
        let Some(verb) = parts.next() else {
            req.reply(false, "empty command");
            return;
        };

        // Read-only queries permitted for any local UID (authenticated by SO_PEERCRED).
        match verb {
            "ping" => {
                req.reply(true, "pong");
                return;
            }
            "ps" => {
                let table = self.format_status();
                req.reply(true, &table);
                return;
            }
            _ => {}
        }

        // All mutating commands strictly require root (`peer_uid == 0`).
        if req.peer_uid != 0 {
            req.reply(false, "permission denied (root required)");
            return;
        }

        match verb {
            "shutdown" => {
                crate::signal::request_shutdown_flag(false);
                req.reply(true, "shutdown requested");
            }
            "reboot" => {
                crate::signal::request_shutdown_flag(true);
                req.reply(true, "reboot requested");
            }
            "reload" => {
                crate::logging::log("Config reload requested (ctl.sock).");
                match self.reload_config() {
                    Ok(msg) => req.reply(true, &msg),
                    Err(e) => req.reply(false, &e),
                }
            }
            "commit" => {
                crate::logging::log("Commit requested (ctl.sock); spawning async commit.");
                match spawn_commit_child() {
                    Ok(pid) => req.reply(true, &format!("commit started (PID {pid})")),
                    Err(e) => req.reply(false, &e),
                }
            }
            "stop" => match parts.next() {
                Some(name) => match self.request_stop_service(name) {
                    Ok(msg) => req.reply(true, &msg),
                    Err(e) => req.reply(false, &e),
                },
                None => req.reply(false, "usage: stop <name>"),
            },
            "start" => match parts.next() {
                Some(name) => match self.request_start_service(name) {
                    Ok(msg) => req.reply(true, &msg),
                    Err(e) => req.reply(false, &e),
                },
                None => req.reply(false, "usage: start <name>"),
            },
            "restart" => match parts.next() {
                Some(name) => match self.request_restart_service(name) {
                    Ok(msg) => req.reply(true, &msg),
                    Err(e) => req.reply(false, &e),
                },
                None => req.reply(false, "usage: restart <name>"),
            },
            _ => req.reply(false, &format!("unknown command '{verb}'")),
        }
    }

    fn request_stop_service(&mut self, name: &str) -> Result<String, String> {
        if !is_valid_service_name(name) {
            return Err(format!("invalid service name '{name}'"));
        }
        let Some(svc) = self.services.get_mut(name) else {
            return Err(format!("unknown service '{name}'"));
        };
        svc.manually_stopped = true;
        // Preserve in-flight `PendingAction::Remove`; cancel any pending Restart/Replace.
        if !matches!(svc.pending_action, PendingAction::Remove) {
            svc.pending_action = PendingAction::None;
        }
        if let Some(pid) = svc.pid {
            crate::logging::log(&format!("  Stopping '{name}' (PID {pid}) [manual]"));
            let already_stopping = svc.state == ServiceState::Stopping;
            svc.state = ServiceState::Stopping;
            svc.start_deadline = None;
            svc.dep_wait_since = None;
            svc.stop_deadline
                .get_or_insert_with(|| Instant::now() + Duration::from_secs(7));
            if !already_stopping {
                svc.send_stop_signal();
            }
            self.status_dirty = true;
            Ok(format!("stopping '{name}' (PID {pid})"))
        } else {
            svc.state = ServiceState::Stopped;
            svc.start_deadline = None;
            svc.dep_wait_since = None;
            self.status_dirty = true;
            crate::logging::log(&format!("  Service '{name}' marked stopped [manual]"));
            Ok(format!("'{name}' stopped"))
        }
    }

    fn request_start_service(&mut self, name: &str) -> Result<String, String> {
        if !is_valid_service_name(name) {
            return Err(format!("invalid service name '{name}'"));
        }
        let Some(cfg) = self.services.get(name).map(|s| &s.config) else {
            return Err(format!("unknown service '{name}'"));
        };
        if let Some(conflict) = self.find_active_conflict(cfg) {
            return Err(format!(
                "cannot start '{name}': conflicts with active service '{conflict}'"
            ));
        }
        if let Some(svc) = self.services.get_mut(name) {
            if matches!(svc.pending_action, PendingAction::Remove) {
                return Err(format!("service '{name}' is being removed by reload"));
            }
            if svc.state == ServiceState::Stopping && svc.pid.is_some() {
                if !matches!(svc.pending_action, PendingAction::Replace(_)) {
                    svc.manually_stopped = false;
                    svc.pending_action = PendingAction::Restart;
                }
                self.status_dirty = true;
                return Ok(format!("scheduled start for '{name}' after stop"));
            }
            if svc.pid.is_some() {
                return Ok(format!("'{name}' already running"));
            }
            svc.manually_stopped = false;
            svc.pending_action = PendingAction::None;
            svc.current_delay = svc.config.restart_delay;
            svc.restart_count = 0;
        }
        crate::logging::log(&format!("  Starting '{name}' [manual]"));
        self.launch_registered_service(name)?;
        Ok(format!("started '{name}'"))
    }

    fn request_restart_service(&mut self, name: &str) -> Result<String, String> {
        if !is_valid_service_name(name) {
            return Err(format!("invalid service name '{name}'"));
        }
        let Some(cfg) = self.services.get(name).map(|s| &s.config) else {
            return Err(format!("unknown service '{name}'"));
        };
        if let Some(conflict) = self.find_active_conflict(cfg) {
            return Err(format!(
                "cannot restart '{name}': conflicts with active service '{conflict}'"
            ));
        }
        let running_pid = self.services.get(name).and_then(|s| s.pid);
        if let Some(pid) = running_pid {
            if let Some(svc) = self.services.get_mut(name) {
                if matches!(svc.pending_action, PendingAction::Remove) {
                    return Err(format!("service '{name}' is being removed by reload"));
                }
                svc.manually_stopped = false;
                if !svc.config.oneshot && !matches!(svc.pending_action, PendingAction::Replace(_)) {
                    svc.pending_action = PendingAction::Restart;
                }
                let already_stopping = svc.state == ServiceState::Stopping;
                svc.state = ServiceState::Stopping;
                svc.start_deadline = None;
                svc.dep_wait_since = None;
                svc.stop_deadline
                    .get_or_insert_with(|| Instant::now() + Duration::from_secs(7));
                crate::logging::log(&format!("  Restarting '{name}' (stopping PID {pid})"));
                if !already_stopping {
                    svc.send_stop_signal();
                }
            }
            self.status_dirty = true;
            Ok(format!("restarting '{name}'"))
        } else {
            if let Some(svc) = self.services.get_mut(name) {
                svc.manually_stopped = false;
                svc.pending_action = PendingAction::None;
                svc.current_delay = svc.config.restart_delay;
                svc.restart_count = 0;
            }
            crate::logging::log(&format!("  Restarting '{name}' (starting)"));
            self.launch_registered_service(name)?;
            Ok(format!("restarted '{name}'"))
        }
    }

    fn poll_conditions(&mut self) {
        // Finish the snapshot before signalling any services.
        let (mut cond_start, mut cond_stop) = (Vec::new(), Vec::new());
        for (name, svc) in &mut self.services {
            match svc.conditions.poll() {
                Some(true) => cond_start.push(name.clone()),
                Some(false) => cond_stop.push(name.clone()),
                None => {}
            }
        }
        for name in cond_stop {
            if let Some(svc) = self.services.get_mut(&name) {
                if let Some(pid) = svc.pid {
                    if !svc.manually_stopped && matches!(svc.pending_action, PendingAction::None) {
                        crate::logging::log(&format!(
                            "  Condition unmet for '{}', stopping (PID {})",
                            name, pid
                        ));
                        svc.pending_action = PendingAction::RecheckConditions;
                        svc.state = ServiceState::Stopping;
                        svc.start_deadline = None;
                        svc.dep_wait_since = None;
                        svc.stop_deadline
                            .get_or_insert_with(|| Instant::now() + Duration::from_secs(7));
                        svc.send_stop_signal();
                        self.status_dirty = true;
                    }
                }
            }
        }
        for name in cond_start {
            if let Some(svc) = self.services.get_mut(&name) {
                if svc.manually_stopped {
                    continue;
                }
                svc.dep_wait_since = None;
                if svc.pid.is_none()
                    && svc.config.socket.is_none()
                    && !matches!(svc.state, ServiceState::Pending | ServiceState::Starting)
                {
                    crate::logging::log(&format!("  Condition met for '{}', scheduling", name));
                    svc.state = ServiceState::Pending;
                    self.status_dirty = true;
                }
            }
        }
    }

    fn process_pending_restarts(&mut self) {
        let now = Instant::now();
        let to_restart: Vec<String> = self
            .services
            .iter()
            .filter(|(_, s)| s.retry_in_ms(now) == Some(0))
            .map(|(n, _)| n.clone())
            .collect();

        for name in to_restart {
            if let Err(e) = self.launch_registered_service(&name) {
                crate::logging::log(&format!("  Restart failed for {name}: {e}"));
            }
        }
    }

    /// Poll `/run/rust-init/svc-{stop,start,restart}/` fallback trigger files.
    fn poll_service_triggers(&mut self) {
        if let Ok(dir) = linux::fs::read_dir(SVC_STOP_DIR) {
            for entry in dir.flatten() {
                if let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) {
                    let _ = linux::fs::remove_file(entry.path());
                    if let Err(e) = self.request_stop_service(&name) {
                        crate::logging::log(&format!("  Stop trigger '{name}': {e}"));
                    }
                }
            }
        }

        if let Ok(dir) = linux::fs::read_dir(SVC_RESTART_DIR) {
            for entry in dir.flatten() {
                if let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) {
                    let _ = linux::fs::remove_file(entry.path());
                    if let Err(e) = self.request_restart_service(&name) {
                        crate::logging::log(&format!("  Restart trigger '{name}': {e}"));
                    }
                }
            }
        }

        if let Ok(dir) = linux::fs::read_dir(SVC_START_DIR) {
            for entry in dir.flatten() {
                if let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) {
                    let _ = linux::fs::remove_file(entry.path());
                    if let Err(e) = self.request_start_service(&name) {
                        crate::logging::log(&format!("  Start trigger '{name}': {e}"));
                    }
                }
            }
        }
    }

    /// Format live RAM service status table (served directly by `ctl.sock ps` and written to `status`).
    pub(crate) fn format_status(&self) -> String {
        let mut buf = String::with_capacity(40 + self.services.len() * 48);
        buf.push_str("# NAME\tSTATE\tPID\tRUNLEVEL\tRESTARTS\n");

        for (name, svc) in &self.services {
            let state = if svc.manually_stopped && svc.state != ServiceState::Stopping {
                "stopped*"
            } else {
                match svc.state {
                    ServiceState::Pending => "pending",
                    ServiceState::Starting => "starting",
                    ServiceState::Running => "running",
                    ServiceState::Stopping => "stopping",
                    ServiceState::Stopped => "stopped",
                    ServiceState::Failed => "failed",
                    ServiceState::Oneshot => "oneshot",
                }
            };
            match svc.pid {
                Some(pid) => {
                    let _ = core::fmt::Write::write_fmt(
                        &mut buf,
                        format_args!(
                            "{}\t{}\t{}\t{}\t{}\n",
                            name, state, pid, svc.config.runlevel, svc.restart_count
                        ),
                    );
                }
                None => {
                    let _ = core::fmt::Write::write_fmt(
                        &mut buf,
                        format_args!(
                            "{}\t{}\t-\t{}\t{}\n",
                            name, state, svc.config.runlevel, svc.restart_count
                        ),
                    );
                }
            }
        }
        buf
    }

    /// Atomically write `/run/rust-init/status` snapshot on state transitions.
    pub(crate) fn write_status(&self) {
        let buf = self.format_status();
        let wrote_tmp = linux::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o644)
            .open(STATUS_TMP_FILE)
            .and_then(|f| f.write_all(buf.as_bytes()))
            .is_ok();
        if wrote_tmp && linux::fs::rename(STATUS_TMP_FILE, STATUS_FILE).is_ok() {
            return;
        }
        let _ = linux::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o644)
            .open(STATUS_FILE)
            .and_then(|f| f.write_all(buf.as_bytes()));
    }

    fn check_reload(&mut self, from_signal: bool) {
        let should_reload = if from_signal {
            crate::logging::log("Config reload requested (SIGHUP).");
            true
        } else if linux::fs::Path::new(RELOAD_TRIGGER).exists() {
            let _ = linux::fs::remove_file(RELOAD_TRIGGER);
            crate::logging::log("Config reload requested.");
            true
        } else if self.auto_reload {
            let new_fp = compute_config_fingerprint(&self.config_path);
            if new_fp != self.config_fingerprint {
                self.config_fingerprint = new_fp;
                crate::logging::log("Configuration changed, auto-reloading.");
                true
            } else {
                false
            }
        } else {
            false
        };

        if should_reload {
            if let Err(e) = self.reload_config() {
                crate::logging::log(&format!("  Reload failed: {e}"));
            }
        }
    }

    /// 100% non-blocking asynchronous config reload.
    /// Compares against `desired_config()` so rapid reloads (e.g. V1 -> V2 -> V1 or
    /// remove -> re-add while `Stopping`) converge cleanly without launching stale configs,
    /// postponing `stop_deadline`, or resetting unchanged timers.
    pub(crate) fn reload_config(&mut self) -> Result<String, String> {
        crate::watchdog::tick();
        let cfg = crate::config::load_runtime_config(&self.config_path)?;

        self.configure_log_pipes(&cfg.services);

        let new_names: BTreeSet<String> = cfg.services.iter().map(|s| s.name.clone()).collect();
        let now = Instant::now();
        let mut removed = 0usize;
        let mut updated = 0usize;
        let mut added = 0usize;

        // 1. Schedule removed services for async stop + cleanup.
        let current_names: Vec<String> = self.services.keys().cloned().collect();
        for name in current_names {
            if !new_names.contains(&name) {
                removed += 1;
                let has_pid = self.services.get(&name).is_some_and(|s| s.pid.is_some());
                if has_pid {
                    crate::logging::log(&format!(
                        "  Reload: stopping removed service '{name}' (async)"
                    ));
                    if let Some(svc) = self.services.get_mut(&name) {
                        let already_stopping = svc.state == ServiceState::Stopping;
                        svc.manually_stopped = true;
                        svc.pending_action = PendingAction::Remove;
                        svc.state = ServiceState::Stopping;
                        svc.start_deadline = None;
                        svc.dep_wait_since = None;
                        svc.stop_deadline.get_or_insert(now + Duration::from_secs(5));
                        if !already_stopping {
                            svc.send_stop_signal();
                        }
                    }
                } else {
                    self.cleanup_removed_service(&name);
                }
            }
        }

        // 2. Schedule changed services for async stop + replacement, handle rapid-reload reverts,
        //    and register brand-new services.
        for svc_cfg in &cfg.services {
            if let Some(existing) = self.services.get(&svc_cfg.name) {
                if existing.desired_config() != Some(svc_cfg) {
                    updated += 1;
                    if existing.pid.is_some() {
                        if existing.config == *svc_cfg && existing.state == ServiceState::Stopping {
                            // Reverted back to the currently-stopping config (e.g. V1 -> V2 -> V1
                            // or remove -> re-add): finish stop and restart cleanly as V1.
                            crate::logging::log(&format!(
                                "  Reload: reverting '{}' to current config after stop",
                                svc_cfg.name
                            ));
                            if let Some(svc) = self.services.get_mut(&svc_cfg.name) {
                                svc.manually_stopped = false;
                                svc.pending_action = PendingAction::Restart;
                            }
                        } else {
                            crate::logging::log(&format!(
                                "  Reload: restarting changed service '{}' (async)",
                                svc_cfg.name
                            ));
                            if let Some(svc) = self.services.get_mut(&svc_cfg.name) {
                                let already_stopping = svc.state == ServiceState::Stopping;
                                svc.manually_stopped = true;
                                svc.pending_action = PendingAction::Replace(Box::new(svc_cfg.clone()));
                                svc.state = ServiceState::Stopping;
                                svc.start_deadline = None;
                                svc.dep_wait_since = None;
                                svc.stop_deadline.get_or_insert(now + Duration::from_secs(5));
                                if !already_stopping {
                                    svc.send_stop_signal();
                                }
                            }
                        }
                    } else {
                        self.cleanup_removed_service(&svc_cfg.name);
                        self.register_scheduled_service(svc_cfg);
                    }
                }
            } else {
                added += 1;
                crate::logging::log(&format!(
                    "  Reload: scheduling new service '{}'",
                    svc_cfg.name
                ));
                self.register_scheduled_service(svc_cfg);
            }
        }

        // 3. Sync timers without wiping unchanged timers' `boot_time` / `last_run`.
        self.timers.sync_configs(cfg.timers);

        self.parallel = cfg.parallel;
        self.auto_reload = cfg.auto_reload;
        self.config_fingerprint = compute_config_fingerprint(&self.config_path);
        self.status_dirty = true;
        let summary =
            format!("reload scheduled (added={added}, updated={updated}, removed={removed})");
        crate::logging::log(&format!("  {summary}"));
        Ok(summary)
    }

    /// Stop all services in topological logging order: producers first, then close
    /// pipe write-ends so downstream loggers flush cleanly through multi-hop chains,
    /// then stop loggers.
    pub(crate) fn stop_all(&mut self) {
        self.shutdown_requested = true;
        for svc in self.services.values_mut() {
            svc.manually_stopped = true;
            svc.pending_action = PendingAction::None;
            svc.start_deadline = None;
            svc.dep_wait_since = None;
        }

        let mut depths: BTreeMap<String, usize> = BTreeMap::new();
        for name in self.services.keys() {
            depths.insert(name.clone(), 0);
        }
        for _ in 0..MAX_LOG_CHAIN_DEPTH {
            let mut changed = false;
            for (producer, logger) in &self.logger_targets {
                let prod_depth = depths.get(producer).copied().unwrap_or(0);
                if let Some(log_depth) = depths.get_mut(logger) {
                    if *log_depth <= prod_depth {
                        *log_depth = prod_depth + 1;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        let max_depth = depths.values().copied().max().unwrap_or(0);

        for level in 0..=max_depth {
            crate::watchdog::tick();
            let level_names: Vec<String> = depths
                .iter()
                .filter(|(_, d)| **d == level)
                .map(|(n, _)| n.clone())
                .collect();

            if level > 0 {
                for logger_name in &level_names {
                    if let Some((_, wr)) = self.log_pipes.get_mut(logger_name) {
                        if *wr >= 0 {
                            let _ = crate::syscall::close_fd(*wr);
                            *wr = -1;
                        }
                    }
                }
                self.wait_group_stopped(&level_names, Duration::from_secs(1));
            }

            let mut any_signaled = false;
            for name in &level_names {
                if let Some(svc) = self.services.get(name) {
                    if let Some(pid) = svc.pid {
                        crate::logging::log(&format!("  Stopping '{name}' (PID {pid})..."));
                        svc.send_stop_signal();
                        any_signaled = true;
                    }
                }
            }

            if any_signaled {
                let wait = if level == 0 {
                    Duration::from_secs(7)
                } else {
                    Duration::from_secs(3)
                };
                self.wait_group_stopped(&level_names, wait);

                for name in &level_names {
                    if let Some(svc) = self.services.get(name) {
                        if let Some(pid) = svc.pid {
                            crate::logging::log(&format!("  Force killing '{name}' (PID {pid})"));
                            svc.send_kill_signal();
                        }
                    }
                }
                self.wait_group_stopped(&level_names, Duration::from_millis(500));
            }
        }

        self.close_all_log_pipes();
    }

    fn wait_group_stopped(&mut self, names: &[String], timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            crate::watchdog::tick();
            self.reap_children();
            let any_running = names
                .iter()
                .any(|n| self.services.get(n).is_some_and(|s| s.pid.is_some()));
            if !any_running {
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            let rem_ms = (deadline - now).as_millis().clamp(1, 100) as i32;
            wait_selfpipe_or_sleep(rem_ms);
        }
    }
}

/// Spawn `rust-init commit` asynchronously in a child process so slow hooks / SD card
/// `tar`/`sync` never block PID 1 or starve `/dev/watchdog`.
fn spawn_commit_child() -> Result<u32, String> {
    let exe = linux::fs::read_link("/proc/self/exe").unwrap_or_else(|_| linux::fs::PathBuf::from("/usr/bin/rust-init"));
    let mut cmd = linux::process::Command::new(exe);
    cmd.arg("commit");
    crate::syscall::ChildSetup::default().apply(&mut cmd);
    cmd.spawn()
        .map(|c| c.id())
        .map_err(|e| format!("spawn commit failed: {e}"))
}

/// Detect circular log chains (`a -> a` or `a -> b -> a`) before wiring pipes.
fn has_log_cycle(
    start: &str,
    first_target: &str,
    by_name: &BTreeMap<&str, &ServiceConfig>,
    has_default_log: bool,
) -> bool {
    let mut visited = BTreeSet::new();
    visited.insert(start);
    let mut cur = first_target;
    for _ in 0..MAX_LOG_CHAIN_DEPTH {
        if !visited.insert(cur) {
            return true;
        }
        let Some(cfg) = by_name.get(cur) else {
            return false;
        };
        if cfg.tty.is_some() {
            return false;
        }
        if let Some(ref next) = cfg.log_service {
            cur = next.as_str();
        } else if has_default_log && cur != "LOG" {
            cur = "LOG";
        } else {
            return false;
        }
    }
    true
}

fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|s| s.strip_prefix(key)).map(str::trim)
}

// PID 1 must be able to reap the new process. ChildSetup starts each service
// in its own session, so unrelated children of the same user do not qualify.
fn eligible_child(status: &str, pid: u32, parent: u32, uid: u32, sid: u32) -> bool {
    let number = |key| status_field(status, key)?.split_whitespace().next()?.parse::<u32>().ok();
    let Some(ids) = status_field(status, "Uid:") else { return false };
    let mut ids = ids.split_whitespace();
    number("Tgid:") == Some(pid) && number("PPid:") == Some(parent)
        && number("NSsid:") == Some(sid)
        && status_field(status, "State:").and_then(|s| s.as_bytes().first())
            .is_some_and(|c| !matches!(c, b'Z' | b'X' | b'x'))
        && (0..4).all(|_| ids.next().and_then(|s| s.parse().ok()) == Some(uid))
        && ids.next().is_none()
}

fn can_adopt(svc: &RunningService, pid: u32) -> bool {
    let Some(current) = svc.pid else { return false };
    let uid = match resolve_service_credentials(&svc.config.user, &svc.config.group) {
        Ok(Some((uid, _))) => uid,
        Ok(None) => match linux::fs::metadata("/proc/self") {
            Ok(m) => m.uid(),
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    let read = |id| linux::fs::read_to_string(format!("/proc/{id}/status"));
    let Ok(old) = read(current) else { return false };
    let Some(sid) = status_field(&old, "NSsid:").and_then(|s| s.split_whitespace().next()?.parse().ok())
        else { return false };
    read(pid).is_ok_and(|s| eligible_child(&s, pid, linux::process::id(), uid, sid))
}

fn wait_selfpipe_or_sleep(timeout_ms: i32) {
    let clamped = timeout_ms.max(1);
    if let Some(rd) = crate::signal::selfpipe_read_fd() {
        let mut pfd = [crate::syscall::PollFd {
            fd: rd,
            events: crate::syscall::POLLIN,
            revents: 0,
        }];
        let _ = crate::syscall::poll_fds(&mut pfd, clamped);
        crate::signal::drain_selfpipe();
    } else {
        linux::time::sleep(Duration::from_millis(clamped.clamp(10, 100) as u64));
    }
}

/// [L-07] Raw kill syscall — doesn't depend on /bin/kill existing
pub fn sys_kill(pid: i32, sig: i32) {
    let _ = crate::syscall::kill_process(pid, sig);
}

/// Snapshot modification timestamps of `init.toml`, service directories, and member
/// service files (including `/etc/sv/<svc>/{run,finish,down}`) so in-place file edits
/// reliably trigger `auto_reload` even when directory `mtime` is unchanged.
fn compute_config_fingerprint(config_path: &str) -> Vec<(String, Option<SystemTime>)> {
    let watched = [
        config_path,
        "/etc/rust-init/services",
        "/etc/rust-init/enabled",
        crate::config::SV_SERVICE_DIR,
    ];
    fingerprint_paths(&watched, crate::config::SV_SERVICE_DIR)
}

fn fingerprint_paths(watched: &[&str], sv_dir: &str) -> Vec<(String, Option<SystemTime>)> {
    let mut out = Vec::with_capacity(16);
    for p in watched {
        let meta = linux::fs::metadata(p).ok();
        let mtime = meta.as_ref().and_then(|m| m.modified().ok());
        out.push(((*p).to_string(), mtime));
        if meta.is_some_and(|m| m.is_dir()) {
            let Ok(entries) = linux::fs::read_dir(p) else {
                continue;
            };
            let mut children: Vec<linux::fs::PathBuf> =
                entries.flatten().map(|e| e.path()).collect();
            children.sort();
            for child in children {
                let cmeta = linux::fs::symlink_metadata(&child).ok();
                let cmtime = cmeta.as_ref().and_then(|m| m.modified().ok());
                out.push((child.to_string_lossy().to_string(), cmtime));
                if *p == sv_dir && child.is_dir() {
                    for leaf in ["run", "finish", "down"] {
                        let lp = child.join(leaf);
                        if let Ok(lm) = linux::fs::symlink_metadata(&lp) {
                            out.push((lp.to_string_lossy().to_string(), lm.modified().ok()));
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::prelude::*;
    use super::Supervisor;
    use crate::config::ServiceConfig;
    use crate::notify::NotifyEvent;
    use crate::service::{RunningService, ServiceState};
    use rustbox_init_abi::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn service_ids_survive_sorted_inserts_and_pid_reuse() {
        let mut table = super::NameTable::default();
        let mut live = super::PidIndex::default();
        let z = table.intern("z");
        let a = table.intern("a");
        assert_eq!(table.intern("z"), z);
        assert_eq!(table.get(z), "z");
        assert_eq!(table.get(a), "a");
        live.insert(9, z);
        live.insert(3, a);
        live.insert(9, a);
        assert_eq!(live.remove(9), Some(a));
        assert_eq!(live.remove(9), None);
        assert_eq!(live.remove(3), Some(a));
    }

    fn svc(name: &str) -> ServiceConfig {
        ServiceConfig {
            name: name.into(),
            runlevel: "boot".into(),
            ..Default::default()
        }
    }

    fn oneshot_true(name: &str) -> ServiceConfig {
        let mut cfg = svc(name);
        cfg.oneshot = true;
        cfg.exec = "/bin/true".into();
        cfg
    }

    fn drive_until<F: Fn(&Supervisor) -> bool>(sup: &mut Supervisor, max: Duration, done: F) {
        let deadline = Instant::now() + max;
        while Instant::now() < deadline {
            sup.step_once();
            if done(sup) {
                return;
            }
            let _ = std::thread::sleep(Duration::from_millis(15));
        }
    }

    #[test]
    fn dag_resolves_reverse_alphabetical_multihop_daemon_chain_in_single_tick() {
        crate::signal::setup_signal_handlers();
        let mut sup = Supervisor::new();

        let mut app = svc("app");
        app.runlevel = "default".into();
        app.exec = "/bin/sleep 10".into();
        app.depends = vec!["cache".into()];

        let mut cache = svc("cache");
        cache.runlevel = "default".into();
        cache.exec = "/bin/sleep 10".into();
        cache.depends = vec!["z_db".into()];

        let mut z_db = svc("z_db");
        z_db.runlevel = "default".into();
        z_db.exec = "/bin/sleep 10".into();

        sup.schedule_boot(&[app, cache, z_db], true);
        // Fixed-point advance_dag() must start all 3 in ONE tick with zero 30s stall!
        sup.advance_dag();

        assert_eq!(sup.services.get("z_db").map(|s| &s.state), Some(&ServiceState::Running));
        assert_eq!(sup.services.get("cache").map(|s| &s.state), Some(&ServiceState::Running));
        assert_eq!(sup.services.get("app").map(|s| &s.state), Some(&ServiceState::Running));
        assert!(sup.boot_announced);

        sup.stop_all();
    }

    #[test]
    fn manual_stop_survives_condition_recovery() {
        let mut sup = Supervisor::new();
        let marker = std::env::temp_dir().join(format!("manual-{}", std::process::id()));
        let mut cfg = oneshot_true("held");
        cfg.condition = Some(format!("path/{}", marker.display()));
        sup.schedule_boot(&[cfg], true);
        sup.request_stop_service("held").unwrap();
        std::fs::File::create_new(&marker).unwrap();
        sup.poll_conditions();
        std::fs::remove_file(marker).unwrap();
        assert_eq!(sup.services["held"].state, ServiceState::Stopped);
        assert!(sup.services["held"].manually_stopped);
    }

    #[test]
    fn condition_recovers_before_reap() {
        crate::signal::setup_signal_handlers();
        let mut sup = Supervisor::new();
        let marker = std::env::temp_dir().join(format!("recover-{}", std::process::id()));
        let mut cfg = svc("recover");
        cfg.exec = "/bin/sleep 5".into();
        cfg.restart = "never".into();
        cfg.condition = Some(format!("!cmdline/absent_marker,path/{}", marker.display()));
        std::fs::File::create_new(&marker).unwrap();
        sup.schedule_boot(&[cfg], true);
        sup.advance_dag();
        assert!(sup.services["recover"].pid.is_some());
        std::fs::remove_file(&marker).unwrap();
        sup.poll_conditions();
        assert_eq!(sup.services["recover"].state, ServiceState::Stopping);
        std::fs::File::create_new(&marker).unwrap();
        sup.poll_conditions();
        let deadline = Instant::now() + Duration::from_secs(6);
        while sup.services["recover"].pid.is_some() && Instant::now() < deadline {
            sup.reap_children();
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::remove_file(marker).unwrap();
        assert!(sup.services["recover"].pid.is_none());
        assert_eq!(sup.services["recover"].state, ServiceState::Pending);
    }

    #[test]
    fn unmet_sysinit_condition_does_not_deadlock_default_services() {
        crate::signal::setup_signal_handlers();
        let mut sup = Supervisor::new();

        let mut gated_sys = oneshot_true("gated_sys");
        gated_sys.runlevel = "sysinit".into();
        gated_sys.condition = Some("cmdline/__rust_init_absent_cmdline_flag__".into());

        let mut def = oneshot_true("def");
        def.runlevel = "default".into();

        sup.schedule_boot(&[gated_sys, def], true);
        drive_until(&mut sup, Duration::from_secs(3), |s| {
            s.services.get("def").is_some_and(|x| x.state == ServiceState::Oneshot)
        });

        assert_eq!(sup.services.get("def").map(|s| &s.state), Some(&ServiceState::Oneshot));
        assert_eq!(sup.services.get("gated_sys").map(|s| &s.state), Some(&ServiceState::Pending));
        assert!(sup.boot_announced);
        // Static cmdline condition must NOT force 1s polling wakeups when idle!
        assert_eq!(sup.next_poll_timeout_ms(None), -1);
    }

    #[test]
    fn dag_respects_before_and_after_ordering() {
        crate::signal::setup_signal_handlers();
        let mut sup = Supervisor::new();
        let mut a = oneshot_true("a");
        a.before = vec!["b".into()];
        let mut b = oneshot_true("b");
        b.after = vec!["a".into()];

        sup.schedule_boot(&[b, a], true);
        sup.advance_dag();
        assert_eq!(sup.services.get("a").map(|s| &s.state), Some(&ServiceState::Starting));
        assert_eq!(sup.services.get("b").map(|s| &s.state), Some(&ServiceState::Pending));

        drive_until(&mut sup, Duration::from_secs(3), |s| {
            s.services.get("b").is_some_and(|x| x.state == ServiceState::Oneshot)
        });
        assert_eq!(sup.services.get("a").map(|s| &s.state), Some(&ServiceState::Oneshot));
        assert_eq!(sup.services.get("b").map(|s| &s.state), Some(&ServiceState::Oneshot));
    }

    #[test]
    fn requires_and_depends_need_active_service() {
        let mut sup = Supervisor::new();
        let mut dep = svc("dep");
        dep.oneshot = true;
        let mut running = RunningService::new(&dep);
        running.state = ServiceState::Oneshot;
        sup.services.insert("dep".into(), running);

        let mut target = svc("target");
        target.requires = vec!["dep".into()];
        target.depends = vec!["dep".into()];

        assert!(sup.validate_hard_requirements(&target).is_ok());
    }

    #[test]
    fn conflicts_block_active_service() {
        let mut sup = Supervisor::new();
        let active_cfg = svc("active");
        let mut active = RunningService::new(&active_cfg);
        active.state = ServiceState::Running;
        sup.services.insert("active".into(), active);

        let mut target = svc("target");
        target.conflicts = vec!["active".into()];

        assert_eq!(sup.find_active_conflict(&target), Some("active".into()));
    }

    #[test]
    fn mainpid_requires_live_child_in_service_session() {
        let valid = "State:\tS (sleeping)\nTgid:\t57\nPPid:\t1\nUid:\t4 4 4 4\nNSsid:\t53\n";
        let ok = |s: &str| super::eligible_child(s, 57, 1, 4, 53);
        assert!(ok(valid));
        for (old, new) in [("4 4 4 4", "4 0 4 4"), ("4 4 4 4", "4 4 0 4"),
            ("4 4 4 4", "4 4 4 0"), ("S (sleeping)", "Z (zombie)"), ("53", "51"),
            ("PPid:\t1", "PPid:\t2"), ("57", "58"), ("4 4 4 4", "4")] {
            assert!(!ok(&valid.replace(old, new)));
        }
    }

    #[test]
    fn apply_notify_events_adopts_valid_child_mainpid_and_rejects_unsafe_pids() {
        let mut sup = Supervisor::new();
        let cfg = svc("notifyd");
        let running = RunningService::new(&cfg);
        sup.services.insert("notifyd".into(), running);

        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let valid_pid = child.id();

        let other_cfg = svc("other");
        let mut other = RunningService::new(&other_cfg);
        other.pid = Some(valid_pid);
        sup.services.insert("other".into(), other);

        for bad_pid in [
            0,
            1,
            2,
            u32::MAX,
            (i32::MAX as u32) + 1,
            std::process::id(),
            valid_pid,
        ] {
            sup.apply_notify_events(vec![NotifyEvent {
                service_name: "notifyd".into(),
                ready: false,
                main_pid: Some(bad_pid),
            }]);
            assert_eq!(
                sup.services.get("notifyd").and_then(|s| s.pid),
                None,
                "unsafe MAINPID={bad_pid} must be rejected"
            );
        }

        sup.services.remove("other");
        // The test launcher and its direct child share a session.
        sup.services.get_mut("notifyd").unwrap().pid = Some(std::process::id());
        sup.apply_notify_events(vec![NotifyEvent {
            service_name: "notifyd".into(),
            ready: true,
            main_pid: Some(valid_pid),
        }]);
        assert_eq!(
            sup.services.get("notifyd").and_then(|svc| svc.pid),
            Some(valid_pid)
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn runtime_environment_does_not_change_declarative_config() {
        let mut cfg = svc("console");
        cfg.exec = "/sbin/getty tty1".into();
        cfg.restart = "always".into();
        cfg.env.push(("TERM".into(), "linux".into()));

        let mut running = RunningService::new(&cfg);
        running.notify_socket = Some("/run/rust-init/notify/console".into());
        running.listen_fd = Some(7);

        assert_eq!(running.config, cfg);
    }

    #[test]
    fn async_dag_starts_required_chain_in_order_and_fails_missing_dep() {
        crate::signal::setup_signal_handlers();
        let mut sup = Supervisor::new();
        let dep = oneshot_true("dep");
        let mut target = oneshot_true("target");
        target.requires = vec!["dep".into()];
        let mut broken = oneshot_true("broken");
        broken.requires = vec!["missing".into()];

        sup.schedule_boot(&[target, dep, broken], false);
        drive_until(&mut sup, Duration::from_secs(3), |s| {
            s.services.get("target").is_some_and(|x| x.state == ServiceState::Oneshot)
                && s.services.get("broken").is_some_and(|x| x.state == ServiceState::Failed)
        });

        assert_eq!(sup.services.get("dep").map(|s| &s.state), Some(&ServiceState::Oneshot));
        assert_eq!(sup.services.get("target").map(|s| &s.state), Some(&ServiceState::Oneshot));
        assert_eq!(sup.services.get("broken").map(|s| &s.state), Some(&ServiceState::Failed));
    }

    #[test]
    fn readiness_gated_dag_waits_for_notification_fd_before_starting_dependent() {
        crate::signal::setup_signal_handlers();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let marker = std::env::temp_dir().join(format!(
            "rust-init-ready-gate-{}-{}.txt",
            std::process::id(),
            nanos
        ));

        let mut db = svc("db");
        db.runlevel = "default".into();
        db.exec = "/bin/sh -c 'sleep 0.2; echo READY >&4; exec sleep 10'".into();
        db.notification_fd = Some(4);
        db.restart = "never".into();

        let mut web = svc("web");
        web.runlevel = "default".into();
        web.oneshot = true;
        web.requires = vec!["db".into()];
        web.exec = format!("/bin/sh -c 'echo started > {}'", marker.display());

        let mut sup = Supervisor::new();
        sup.schedule_boot(&[web, db], true);
        sup.step_once();

        assert_eq!(sup.services.get("db").map(|s| &s.state), Some(&ServiceState::Starting));
        assert_eq!(sup.services.get("web").map(|s| &s.state), Some(&ServiceState::Pending));
        assert!(!marker.exists());

        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            sup.poll_once();
            sup.step_once();
            if sup.services.get("web").is_some_and(|s| s.state == ServiceState::Oneshot) {
                break;
            }
        }

        assert_eq!(sup.services.get("db").map(|s| &s.state), Some(&ServiceState::Running));
        assert_eq!(sup.services.get("web").map(|s| &s.state), Some(&ServiceState::Oneshot));
        assert_eq!(std::fs::read_to_string(&marker).unwrap().trim(), "started");

        sup.stop_all();
        let _ = std::fs::remove_file(&marker);
    }

    #[test]
    fn async_reload_handles_sighup_and_rapid_revert_without_launching_stale_v2() {
        crate::signal::setup_signal_handlers();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rust-init-async-reload-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("init.toml");
        let mark_v2 = dir.join("v2.ok");
        let mark_v1 = dir.join("v1.ok");

        let cfg_v1 = format!(
            "[system]\nparallel = true\nauto_reload = false\n[[service]]\nname = \"worker\"\nrunlevel = \"default\"\nexec = \"/bin/sh -c 'trap \\\"sleep 0.2; exit 0\\\" TERM; echo v1 >> {}; sleep 30 & wait'\"\nrestart = \"always\"\n",
            mark_v1.display()
        );
        let cfg_v2 = format!(
            "[system]\nparallel = true\nauto_reload = false\n[[service]]\nname = \"worker\"\nrunlevel = \"default\"\nexec = \"/bin/sh -c 'echo v2 > {}; exec sleep 30'\"\nrestart = \"always\"\n",
            mark_v2.display()
        );

        std::fs::write(&cfg_path, &cfg_v1).unwrap();
        let parsed1 = crate::config::load_config(cfg_path.to_str().unwrap()).unwrap();
        let mut sup = Supervisor::new();
        sup.set_config_path(cfg_path.to_str().unwrap());
        sup.set_auto_reload(false);
        sup.schedule_boot(&parsed1.services, true);
        sup.step_once();
        let pid1 = sup.services.get("worker").and_then(|s| s.pid).expect("worker started");

        drive_until(&mut sup, Duration::from_secs(2), |_| mark_v1.exists());
        assert!(mark_v1.exists(), "first worker never installed its TERM handler");
        // Trigger reload via real SIGHUP (with auto_reload = false!) to V2.
        std::fs::write(&cfg_path, &cfg_v2).unwrap();
        crate::syscall::kill_process(std::process::id() as i32, crate::syscall::SIGHUP).unwrap();
        // HUP can be delivered to another thread after kill returns.
        drive_until(&mut sup, Duration::from_secs(2), |s| {
            s.services.get("worker").is_some_and(|w| w.state == ServiceState::Stopping)
        });
        assert_eq!(sup.services.get("worker").map(|s| &s.state), Some(&ServiceState::Stopping));

        // Immediately revert config back to V1 BEFORE old worker finishes stopping!
        std::fs::write(&cfg_path, &cfg_v1).unwrap();
        sup.reload_config().unwrap();

        drive_until(&mut sup, Duration::from_secs(4), |s| {
            s.services.get("worker").is_some_and(|w| w.pid.is_some() && w.pid != Some(pid1))
        });

        assert!(!mark_v2.exists(), "reverted V2 config must NEVER launch!");
        assert_eq!(
            sup.services.get("worker").map(|w| w.config.exec.contains("v1")),
            Some(true)
        );

        sup.stop_all();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn idle_supervisor_sleeps_indefinitely_without_polling() {
        let sup = Supervisor::new();
        assert_eq!(sup.next_poll_timeout_ms(None), -1);
    }

    #[test]
    fn manual_restart_and_condition_loss() {
        crate::signal::setup_signal_handlers();
        for socket in [false, true] {
            let mut sup = Supervisor::new();
            let dir = std::env::temp_dir().join(format!("restart-{}", std::process::id()));
            let mut cfg = svc("restart_test");
            cfg.exec = "/bin/sleep 30".into();
            cfg.restart = "never".into();
            cfg.condition = Some(format!("!cmdline/absent_marker,path/{}", dir.display()));
            if socket { cfg.socket = Some(format!("unix:{}.sock", dir.display())); }
            sup.register_scheduled_service(&cfg);
            let name = &cfg.name;
            assert!(sup.request_start_service(name).is_err());
            std::fs::File::create_new(&dir).unwrap();
            sup.poll_conditions();
            sup.request_start_service(name).unwrap();
            let pid = sup.services[name].pid.unwrap();
            sup.request_restart_service(name).unwrap();
            let reap = |s: &mut Supervisor| {
                for _ in 0..500 {
                    s.reap_children();
                    if s.services[name].pid.is_none() { return; }
                    std::thread::sleep(Duration::from_millis(5));
                }
                panic!("did not reap service");
            };
            reap(&mut sup);
            sup.process_pending_restarts();
            assert_ne!(sup.services[name].pid.unwrap(), pid);
            assert_eq!(sup.services[name].listen_fd.is_some(), socket);
            std::fs::remove_file(&dir).unwrap();
            sup.poll_conditions();
            assert_eq!(sup.services[name].state, ServiceState::Stopping);
            reap(&mut sup);
            assert_eq!(sup.services[name].state, ServiceState::Stopped);
            let mut listeners = 0;
            sup.sockets.prepare_poll(Instant::now(), |_, _| listeners += 1);
            assert_eq!(listeners, usize::from(socket));
        }
    }

    #[test]
    fn socket_activated_service_does_not_autostart_without_client() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let sock_path = std::env::temp_dir().join(format!(
            "rust-init-sockact-{}-{}.sock",
            std::process::id(),
            nanos
        ));

        let mut cfg = svc("on_demand");
        cfg.exec = "/bin/sleep 10".into();
        cfg.restart = "always".into();
        cfg.restart_delay = 0;
        cfg.socket = Some(format!("unix:{}", sock_path.display()));

        let mut sup = Supervisor::new();
        sup.register_socket_service(&cfg);
        sup.process_pending_restarts();

        let entry = sup.services.get("on_demand").unwrap();
        assert_eq!(entry.pid, None);
        assert_eq!(entry.state, ServiceState::Stopped);
        sup.sockets.clear();
    }

    #[test]
    fn log_pipe_chain_rejects_cycles_and_streams_across_hops() {
        crate::signal::setup_signal_handlers();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let out_file = std::env::temp_dir().join(format!(
            "rust-init-logchain-{}-{}.txt",
            std::process::id(),
            nanos
        ));

        let mut cyc_a = svc("cyc_a");
        cyc_a.log_service = Some("cyc_b".into());
        let mut cyc_b = svc("cyc_b");
        cyc_b.log_service = Some("cyc_a".into());
        let mut cyc_sup = Supervisor::new();
        cyc_sup.configure_log_pipes(&[cyc_a, cyc_b]);
        assert!(cyc_sup.logger_targets.is_empty());
        assert!(cyc_sup.log_pipes.is_empty());

        let mut down_log = svc("down_log");
        down_log.disabled_by_default = true;
        let mut tty_log = svc("tty_log");
        tty_log.tty = Some("tty1".into());
        let mut p1 = svc("p1");
        p1.log_service = Some("down_log".into());
        let mut p2 = svc("p2");
        p2.log_service = Some("tty_log".into());
        let mut bad_sup = Supervisor::new();
        bad_sup.configure_log_pipes(&[down_log, tty_log, p1, p2]);
        assert!(bad_sup.logger_targets.is_empty());
        assert!(bad_sup.log_pipes.is_empty());

        let mut sink = svc("sink");
        sink.exec = format!("/bin/sh -c 'cat > {}'", out_file.display());
        sink.restart = "never".into();

        let mut filter = svc("filter");
        filter.exec =
            "/bin/sh -c 'while IFS= read -r line; do echo \"FILTERED:$line\"; done'".into();
        filter.log_service = Some("sink".into());
        filter.restart = "never".into();

        let mut producer = svc("producer");
        producer.oneshot = true;
        producer.exec = "/bin/sh -c 'echo hello-chain'".into();
        producer.log_service = Some("filter".into());

        let all = vec![producer, filter, sink];
        let mut sup = Supervisor::new();
        sup.schedule_boot(&all, true);
        assert_eq!(sup.log_pipes.len(), 2);

        drive_until(&mut sup, Duration::from_secs(4), |s| {
            s.services.get("producer").is_some_and(|p| p.state == ServiceState::Oneshot)
        });

        sup.stop_all();

        let content = std::fs::read_to_string(&out_file).unwrap_or_default();
        let _ = std::fs::remove_file(&out_file);
        assert_eq!(content.trim(), "FILTERED:hello-chain");
    }

    #[test]
    fn notification_fd_readiness_and_setup_finish_lifecycle() {
        crate::signal::setup_signal_handlers();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let marker_dir = std::env::temp_dir().join(format!(
            "rust-init-lifecycle-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&marker_dir).unwrap();
        let setup_mark = marker_dir.join("setup.ok");
        let finish_mark = marker_dir.join("finish.ok");

        let mut app = svc("app");
        app.setup_exec = Some(format!("/bin/sh -c 'echo setup > {}'", setup_mark.display()));
        app.exec = "/bin/sh -c 'echo READY >&4; sleep 0.1; exit 7'".into();
        app.finish_exec = Some(format!(
            "/bin/sh -c 'echo $1:$2 > {}' _",
            finish_mark.display()
        ));
        app.notification_fd = Some(4);
        app.restart = "never".into();

        let mut sup = Supervisor::new();
        sup.start_service(&app);

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_ready = false;
        while Instant::now() < deadline {
            sup.reap_children();
            sup.poll_notify_pipe("app");
            if sup.services.get("app").is_some_and(|s| s.ready) {
                saw_ready = true;
            }
            if sup
                .services
                .get("app")
                .is_some_and(|s| s.pid.is_none() && s.state == ServiceState::Failed)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        assert!(saw_ready, "service never signaled readiness on notification-fd 4");
        assert_eq!(
            std::fs::read_to_string(&setup_mark).unwrap().trim(),
            "setup"
        );
        assert_eq!(
            std::fs::read_to_string(&finish_mark).unwrap().trim(),
            "7:0"
        );
        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn control_server_live_ps_and_error_replies_via_supervisor() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let sock_path = std::env::temp_dir()
            .join(format!("rust-init-supctl-{}-{}.sock", std::process::id(), nanos))
            .to_string_lossy()
            .to_string();

        let mut sup = Supervisor::new();
        sup.bind_control_socket_at(&sock_path).unwrap();
        let mut s1 = svc("alpha");
        s1.disabled_by_default = true;
        sup.schedule_boot(&[s1], true);

        let p1 = sock_path.clone();
        let t1 = std::thread::spawn(move || crate::signal::send_control_request_to(&p1, "ps"));
        drive_until(&mut sup, Duration::from_secs(2), |_| t1.is_finished());
        let ps_out = t1.join().unwrap().unwrap();
        assert!(ps_out.contains("alpha\tstopped*"), "unexpected ps output: {ps_out}");

        let p2 = sock_path.clone();
        let t2 = std::thread::spawn(move || {
            crate::signal::send_control_request_to(&p2, "start nonexistent")
        });
        drive_until(&mut sup, Duration::from_secs(2), |_| t2.is_finished());
        let res = t2.join().unwrap();
        assert!(matches!(res, Err(crate::signal::ControlError::Rejected(_))));
    }

    #[test]
    fn config_fingerprint_detects_inplace_member_file_modification() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rust-init-fp-{}-{}",
            std::process::id(),
            nanos
        ));
        let svc_dir = root.join("services");
        let sv_dir = root.join("sv");
        std::fs::create_dir_all(&svc_dir).unwrap();
        std::fs::create_dir_all(sv_dir.join("app")).unwrap();
        let unit = svc_dir.join("web.toml");
        let sv_run = sv_dir.join("app/run");
        std::fs::write(&unit, "exec = \"/bin/true\"\n").unwrap();
        std::fs::write(&sv_run, "#!/bin/sh\nexec /bin/true\n").unwrap();

        let svc_s = svc_dir.to_string_lossy().to_string();
        let sv_s = sv_dir.to_string_lossy().to_string();
        let fp1 = super::fingerprint_paths(&[&svc_s, &sv_s], &sv_s);
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&unit, "exec = \"/bin/false\"\n").unwrap();
        let fp2 = super::fingerprint_paths(&[&svc_s, &sv_s], &sv_s);
        assert_ne!(fp1, fp2, "in-place service file edit must change fingerprint");

        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&sv_run, "#!/bin/sh\nexec /bin/false\n").unwrap();
        let fp3 = super::fingerprint_paths(&[&svc_s, &sv_s], &sv_s);
        assert_ne!(fp2, fp3, "in-place /etc/sv/<svc>/run edit must change fingerprint");
        let _ = std::fs::remove_dir_all(root);
    }
}
