/// Service lifecycle — start, stop, TTY sessions, log pipes, and status tracking.

use crate::config::{ServiceConfig, is_valid_service_name};
use std::ffi::CString;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::RawFd;
use std::os::unix::process::CommandExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicePhase {
    Setup,
    Run,
    Finish,
}

#[derive(Debug, Clone)]
pub enum PendingAction {
    None,
    Restart,
    Remove,
    Replace(Box<ServiceConfig>),
}

#[derive(Debug)]
pub struct RunningService {
    pub config: ServiceConfig,
    /// Runtime-only supervisor state. Keep it separate from the declarative
    /// service environment so reload comparisons remain stable. Explicit
    /// fields avoid allocating a second hash table for every service.
    pub notify_socket: Option<String>,
    pub listen_fd: Option<i32>,
    /// Borrowed from Supervisor::log_pipes — never closed by RunningService.
    pub log_in_fd: Option<RawFd>,
    /// Borrowed from Supervisor::log_pipes — never closed by RunningService.
    pub log_out_fd: Option<RawFd>,
    /// Owned by RunningService until readiness is received or service exits.
    pub notify_pipe_rd: Option<RawFd>,
    pub notify_pipe_bytes: usize,
    pub ready: bool,
    pub phase: ServicePhase,
    pub adopted_mainpid: bool,
    pub last_exit_code: i32,
    pub last_term_sig: i32,
    pub pid: Option<u32>,
    pub state: ServiceState,
    pub restart_count: u32,
    pub current_delay: u64,
    pub order_index: usize,
    pub last_start: std::time::Instant,
    pub dep_wait_since: Option<std::time::Instant>,
    pub start_deadline: Option<std::time::Instant>,
    pub stop_deadline: Option<std::time::Instant>,
    pub manually_stopped: bool,
    pub pending_action: PendingAction,
}

#[derive(Debug, PartialEq)]
pub enum ServiceState {
    Pending,    // Registered in DAG; waiting for dependencies, barrier, or conditions
    Starting,   // Spawned (oneshot, setup, or daemon awaiting readiness) or waiting restart backoff
    Running,    // Long-running service, active & ready
    Stopping,   // Stop signal sent (or finish hook running); waiting asynchronously for exit
    Stopped,    // Exited cleanly or manually stopped / socket-idle
    Failed,     // Exited with error or unmet hard dependency
    Oneshot,    // Oneshot completed successfully
}

impl Drop for RunningService {
    fn drop(&mut self) {
        self.close_notify_pipe();
    }
}

impl RunningService {
    pub fn new(config: &ServiceConfig) -> Self {
        let now = std::time::Instant::now();
        Self {
            config: config.clone(),
            notify_socket: None,
            listen_fd: None,
            log_in_fd: None,
            log_out_fd: None,
            notify_pipe_rd: None,
            notify_pipe_bytes: 0,
            ready: false,
            phase: ServicePhase::Run,
            adopted_mainpid: false,
            last_exit_code: 0,
            last_term_sig: 0,
            pid: None,
            state: ServiceState::Starting,
            restart_count: 0,
            current_delay: config.restart_delay,
            order_index: 0,
            last_start: now,
            dep_wait_since: None,
            start_deadline: None,
            stop_deadline: None,
            manually_stopped: config.disabled_by_default,
            pending_action: PendingAction::None,
        }
    }

    /// Effective desired declarative config, accounting for any in-flight async reload action.
    pub fn desired_config(&self) -> Option<&ServiceConfig> {
        match &self.pending_action {
            PendingAction::Remove => None,
            PendingAction::Replace(cfg) => Some(cfg.as_ref()),
            PendingAction::None | PendingAction::Restart => Some(&self.config),
        }
    }

    pub fn requires_readiness_signal(&self) -> bool {
        !self.config.oneshot && (self.config.notification_fd.is_some() || self.config.notify)
    }

    pub fn mark_ready(&mut self) {
        self.ready = true;
        self.start_deadline = None;
        if self.state == ServiceState::Starting && !self.config.oneshot && self.phase == ServicePhase::Run {
            self.state = ServiceState::Running;
        }
    }

    pub fn close_notify_pipe(&mut self) {
        if let Some(fd) = self.notify_pipe_rd.take() {
            let _ = crate::syscall::close_fd(fd);
        }
        self.notify_pipe_bytes = 0;
    }

    pub fn stop_signal(&self) -> i32 {
        self.config.down_signal.unwrap_or(crate::syscall::SIGTERM)
    }

    /// Send configured stop signal (plus SIGCONT for stopped jobs) to the service's
    /// process group when PID 1 created its session, or directly to an adopted MAINPID.
    pub fn send_stop_signal(&self) {
        let Some(pid) = self.pid else { return };
        let sig = self.stop_signal();
        self.signal_service_pid(pid, sig);
        if sig != crate::syscall::SIGKILL {
            self.signal_service_pid(pid, crate::syscall::SIGCONT);
        }
    }

    /// Force-kill the service (and its process group when owned).
    pub fn send_kill_signal(&self) {
        let Some(pid) = self.pid else { return };
        self.signal_service_pid(pid, crate::syscall::SIGKILL);
    }

    fn signal_service_pid(&self, pid: u32, sig: i32) {
        if pid <= 2 || pid > i32::MAX as u32 {
            return;
        }
        let pid_i32 = pid as i32;
        if !self.adopted_mainpid {
            if crate::syscall::kill_process(-pid_i32, sig).is_err() {
                let _ = crate::syscall::kill_process(pid_i32, sig);
            }
        } else {
            let _ = crate::syscall::kill_process(pid_i32, sig);
        }
    }

    /// Start the service: run `setup_exec` first if configured, otherwise `exec`.
    pub fn start(&mut self) -> Result<(), String> {
        self.validate_name()?;
        if self.config.setup_exec.is_some() {
            self.start_setup()
        } else {
            self.start_run()
        }
    }

    fn validate_name(&self) -> Result<(), String> {
        if !is_valid_service_name(&self.config.name) {
            return Err(format!(
                "service '{}': invalid name (use [a-zA-Z0-9_-.], no leading dot or '..')",
                self.config.name
            ));
        }
        Ok(())
    }

    fn record_spawn_failure(&mut self) {
        if !self.config.oneshot
            && self.config.socket.is_none()
            && self.config.restart == "always"
            && !self.manually_stopped
        {
            self.restart_count = self.restart_count.saturating_add(1);
            self.current_delay = self
                .current_delay
                .max(1)
                .saturating_mul(2)
                .min(self.config.restart_max_delay.max(1));
            self.last_start = std::time::Instant::now();
            self.state = ServiceState::Starting;
        } else {
            self.state = ServiceState::Failed;
        }
    }

    /// Start the optional `setup` hook before `run`.
    pub fn start_setup(&mut self) -> Result<(), String> {
        self.validate_name()?;
        let Some(setup_cmd) = self.config.setup_exec.clone() else {
            return self.start_run();
        };
        let parts = parse_exec_argv(&setup_cmd)
            .map_err(|e| format!("service '{}' setup: {e}", self.config.name))?;
        if parts.is_empty() {
            return self.start_run();
        }

        let need_creds = resolve_service_credentials(&self.config.user, &self.config.group)
            .map_err(|error| format!("service '{}': {error}", self.config.name))?;
        let devnull = CString::new("/dev/null").unwrap();
        let log_out_fd = self.log_out_fd;

        let mut command = std::process::Command::new(&parts[0]);
        command.args(&parts[1..]);
        self.apply_common_command_env(&mut command);

        if log_out_fd.is_none() {
            attach_fallback_log_stdio(&mut command, &self.config.name);
        }

        unsafe {
            command.pre_exec(move || {
                crate::syscall::reset_child_signals();
                let _ = crate::syscall::create_session();
                crate::syscall::redirect_stdin_devnull(&devnull);
                if let Some(fd) = log_out_fd {
                    crate::syscall::dup2_inheritable(fd, 1)?;
                    crate::syscall::dup2_inheritable(fd, 2)?;
                }
                if let Some((uid, gid)) = need_creds {
                    crate::syscall::drop_privileges(uid, gid)?;
                }
                Ok(())
            });
        }

        match command.spawn() {
            Ok(child) => {
                let pid = child.id();
                crate::logging::log(&format!(
                    "  Running setup for '{}' (PID {})",
                    self.config.name, pid
                ));
                let now = std::time::Instant::now();
                self.pid = Some(pid);
                self.phase = ServicePhase::Setup;
                self.state = ServiceState::Starting;
                self.adopted_mainpid = false;
                self.ready = false;
                self.stop_deadline = None;
                self.last_start = now;
                self.start_deadline = Some(now + std::time::Duration::from_secs(120));
                Ok(())
            }
            Err(e) => {
                self.record_spawn_failure();
                Err(format!("service '{}': setup spawn failed: {e}", self.config.name))
            }
        }
    }

    /// Start the main service executable (`run`).
    pub fn start_run(&mut self) -> Result<(), String> {
        self.validate_name()?;
        self.close_notify_pipe();

        let parts = parse_exec_argv(&self.config.exec)
            .map_err(|e| format!("service '{}': {e}", self.config.name))?;
        if parts.is_empty() {
            return Err(format!("service '{}': empty exec", self.config.name));
        }

        let cmd = &parts[0];
        let args = &parts[1..];

        let mut command = std::process::Command::new(cmd);
        command.args(args);
        self.apply_common_command_env(&mut command);

        if let Some(socket) = &self.notify_socket {
            command.env("NOTIFY_SOCKET", socket);
        }

        // Only trust Supervisor-owned socket listener FD — never user-supplied env.LISTEN_FD.
        let need_socket = self.listen_fd;
        if need_socket.is_some() {
            command.env("LISTEN_FDS", "1");
        }

        let need_creds = resolve_service_credentials(&self.config.user, &self.config.group)
            .map_err(|error| format!("service '{}': {error}", self.config.name))?;

        let tty_cstr = match self.config.tty.as_deref() {
            Some(spec) => {
                let resolved = crate::console::resolve_service_tty(spec).ok_or_else(|| {
                    format!("service '{}': invalid tty '{spec}'", self.config.name)
                })?;
                Some(
                    CString::new(resolved)
                        .map_err(|_| format!("service '{}': invalid tty path", self.config.name))?,
                )
            }
            None => None,
        };

        let devnull = CString::new("/dev/null").unwrap();
        let log_in_fd = if tty_cstr.is_none() { self.log_in_fd } else { None };
        let log_out_fd = if tty_cstr.is_none() { self.log_out_fd } else { None };

        // Optional readiness notification pipe (non-blocking, CLOEXEC in PID 1).
        let notify_pipe = if let Some(target_fd) = self.config.notification_fd {
            if !(3..=1024).contains(&target_fd) || (need_socket.is_some() && target_fd == 3) {
                return Err(format!(
                    "service '{}': notification_fd {target_fd} conflicts with stdio/socket fd",
                    self.config.name
                ));
            }
            let (rd, wr) = crate::syscall::pipe2_flags(
                crate::syscall::O_NONBLOCK | crate::syscall::O_CLOEXEC,
            )
            .map_err(|e| format!("service '{}': notification pipe: {e}", self.config.name))?;
            Some((rd, wr, target_fd))
        } else {
            None
        };

        // Reserve target fd 3 (socket) and target_fd (notification-fd) in PID 1 BEFORE
        // Command::spawn() allocates std's internal exec-error pipe, guaranteeing std's
        // error pipe can NEVER collide with either target descriptor during pre_exec.
        let mut reserved_sock_fd3 = false;
        let mut child_sock = need_socket;
        if let Some(sock_fd) = need_socket {
            if !crate::syscall::fd_is_open(3)
                && crate::syscall::dup3_cloexec(sock_fd, 3).is_ok()
            {
                reserved_sock_fd3 = true;
                child_sock = Some(3);
            }
        }

        let mut reserved_notify_target: Option<RawFd> = None;
        let mut child_notify = notify_pipe.map(|(_, wr, target_fd)| (wr, target_fd));
        if let Some((_, wr, target_fd)) = notify_pipe {
            if !crate::syscall::fd_is_open(target_fd)
                && crate::syscall::dup3_cloexec(wr, target_fd).is_ok()
            {
                reserved_notify_target = Some(target_fd);
                child_notify = Some((target_fd, target_fd));
            }
        }

        // Only attach file logging when service has neither a controlling TTY nor a log pipe.
        if tty_cstr.is_none() && log_out_fd.is_none() {
            attach_fallback_log_stdio(&mut command, &self.config.name);
        }

        // 100% async-signal-safe pre_exec: zero heap allocations, zero locks.
        unsafe {
            command.pre_exec(move || {
                crate::syscall::reset_child_signals();

                if let Some(ref tty) = tty_cstr {
                    crate::syscall::attach_controlling_tty(tty)?;
                } else {
                    let _ = crate::syscall::create_session();
                    if let Some(in_fd) = log_in_fd {
                        crate::syscall::dup2_inheritable(in_fd, 0)?;
                    } else {
                        crate::syscall::redirect_stdin_devnull(&devnull);
                    }
                    if let Some(out_fd) = log_out_fd {
                        crate::syscall::dup2_inheritable(out_fd, 1)?;
                        crate::syscall::dup2_inheritable(out_fd, 2)?;
                    }
                }

                // Safely place socket activation fd (3) and notification-fd without clobbering.
                let mut sock_opt = child_sock;
                let mut notify_opt = child_notify;
                if let (Some(sock_fd), Some((wr_fd, target_fd))) = (sock_opt, notify_opt) {
                    if sock_fd == target_fd {
                        let moved = crate::syscall::dup_cloexec_min(sock_fd, 3)?;
                        sock_opt = Some(moved);
                    }
                    if wr_fd == 3 {
                        let moved = crate::syscall::dup_cloexec_min(wr_fd, 3)?;
                        notify_opt = Some((moved, target_fd));
                    }
                }
                if let Some(sock_fd) = sock_opt {
                    crate::socket::prepare_socket_fd(sock_fd)?;
                }
                if let Some((wr_fd, target_fd)) = notify_opt {
                    crate::syscall::dup2_inheritable(wr_fd, target_fd)?;
                }

                // [H-04, R2-10] Credential drop: setgroups → setgid → setuid
                if let Some((uid, gid)) = need_creds {
                    crate::syscall::drop_privileges(uid, gid)?;
                }
                Ok(())
            });
        }

        let spawn_result = command.spawn();

        // Always release temporary parent-side reservations and notify write-end immediately.
        if reserved_sock_fd3 {
            let _ = crate::syscall::close_fd(3);
        }
        if let Some(t) = reserved_notify_target {
            let _ = crate::syscall::close_fd(t);
        }
        if let Some((_, wr, _)) = notify_pipe {
            let _ = crate::syscall::close_fd(wr);
        }

        match spawn_result {
            Ok(child) => {
                let pid = child.id();
                crate::logging::log(&format!("  Started '{}' (PID {})", self.config.name, pid));

                // [R7-05] Write PID file — remove first to avoid symlink following
                let pid_path = format!("/run/{}.pid", self.config.name);
                let _ = std::fs::remove_file(&pid_path);
                let _ = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&pid_path)
                    .and_then(|mut f| {
                        use std::io::Write;
                        f.write_all(pid.to_string().as_bytes())
                    });

                // Assign to cgroup if limits are set
                if self.config.memory_limit.is_some() || self.config.cpu_limit.is_some() {
                    match crate::cgroup::setup_cgroup(
                        &self.config.name,
                        self.config.memory_limit.as_deref(),
                        self.config.cpu_limit.as_deref(),
                    ) {
                        Ok(cg_path) => {
                            if let Err(e) = crate::cgroup::assign_pid(&cg_path, pid) {
                                crate::logging::log(&format!("  WARNING: cgroup assign: {e}"));
                            }
                        }
                        Err(e) => {
                            crate::logging::log(&format!("  WARNING: cgroup setup: {e}"));
                        }
                    }
                }

                let now = std::time::Instant::now();
                let needs_readiness = self.requires_readiness_signal();
                self.notify_pipe_rd = notify_pipe.map(|(rd, _, _)| rd);
                self.ready = !needs_readiness;
                self.pid = Some(pid);
                self.phase = ServicePhase::Run;
                self.adopted_mainpid = false;
                self.stop_deadline = None;
                // Oneshots stay Starting until exit; daemons with notification-fd/ready_cmd
                // stay Starting until they signal readiness (or 30s readiness timeout).
                if self.config.oneshot {
                    self.state = ServiceState::Starting;
                    self.start_deadline = Some(now + std::time::Duration::from_secs(120));
                } else if needs_readiness {
                    self.state = ServiceState::Starting;
                    self.start_deadline = Some(now + std::time::Duration::from_secs(30));
                } else {
                    self.state = ServiceState::Running;
                    self.start_deadline = None;
                }
                self.last_start = now;
                Ok(())
            }
            Err(e) => {
                if let Some((rd, _, _)) = notify_pipe {
                    let _ = crate::syscall::close_fd(rd);
                }
                self.record_spawn_failure();
                Err(format!("service '{}': spawn failed: {e}", self.config.name))
            }
        }
    }

    /// Start the optional `finish <exit_code> <term_sig>` hook after `run` exits.
    pub fn start_finish(&mut self, exit_code: i32, term_sig: i32) -> Result<bool, String> {
        let Some(finish_cmd) = self.config.finish_exec.clone() else {
            return Ok(false);
        };
        let parts = parse_exec_argv(&finish_cmd)
            .map_err(|e| format!("service '{}' finish: {e}", self.config.name))?;
        if parts.is_empty() {
            return Ok(false);
        }

        let need_creds = resolve_service_credentials(&self.config.user, &self.config.group)
            .map_err(|error| format!("service '{}': {error}", self.config.name))?;
        let devnull = CString::new("/dev/null").unwrap();
        let log_out_fd = self.log_out_fd;

        let mut command = std::process::Command::new(&parts[0]);
        command.args(&parts[1..]);
        command.arg(exit_code.to_string());
        command.arg(term_sig.to_string());
        self.apply_common_command_env(&mut command);

        if log_out_fd.is_none() {
            attach_fallback_log_stdio(&mut command, &self.config.name);
        }

        unsafe {
            command.pre_exec(move || {
                crate::syscall::reset_child_signals();
                let _ = crate::syscall::create_session();
                crate::syscall::redirect_stdin_devnull(&devnull);
                if let Some(fd) = log_out_fd {
                    crate::syscall::dup2_inheritable(fd, 1)?;
                    crate::syscall::dup2_inheritable(fd, 2)?;
                }
                if let Some((uid, gid)) = need_creds {
                    crate::syscall::drop_privileges(uid, gid)?;
                }
                Ok(())
            });
        }

        match command.spawn() {
            Ok(child) => {
                let pid = child.id();
                self.pid = Some(pid);
                self.phase = ServicePhase::Finish;
                self.state = ServiceState::Stopping;
                self.stop_deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(10));
                self.adopted_mainpid = false;
                Ok(true)
            }
            Err(e) => Err(format!(
                "service '{}': finish spawn failed: {e}",
                self.config.name
            )),
        }
    }

    fn apply_common_command_env(&self, command: &mut std::process::Command) {
        if let Some(ref dir) = self.config.service_dir {
            command.current_dir(dir);
        }
        for (k, v) in &self.config.env {
            command.env(k, v);
        }
    }

    /// Handle service exit — decide whether to restart.
    pub fn handle_exit(&mut self, status: i32) -> bool {
        self.pid = None;
        self.phase = ServicePhase::Run;
        self.close_notify_pipe();
        self.ready = false;
        self.start_deadline = None;
        self.stop_deadline = None;

        // Clean PID file and cgroup
        let pid_path = format!("/run/{}.pid", self.config.name);
        let _ = std::fs::remove_file(&pid_path);
        crate::cgroup::cleanup_cgroup(&self.config.name);

        if self.config.oneshot {
            self.pending_action = PendingAction::None;
            // [C-05] NOW set to Oneshot (success) or Failed
            self.state = if status == 0 {
                ServiceState::Oneshot
            } else {
                ServiceState::Failed
            };
            return false;
        }

        if self.manually_stopped {
            if matches!(self.pending_action, PendingAction::Restart) {
                self.pending_action = PendingAction::None;
            }
            self.state = ServiceState::Stopped;
            return false;
        }

        if matches!(self.pending_action, PendingAction::Restart) {
            self.pending_action = PendingAction::None;
            self.current_delay = 0;
            self.state = ServiceState::Starting;
            return true;
        }

        // Socket-activated services re-arm via SocketManager rather than auto-restarting.
        if self.config.socket.is_some() {
            self.state = if status == 0 {
                ServiceState::Stopped
            } else {
                ServiceState::Failed
            };
            return false;
        }

        let should_restart = match self.config.restart.as_str() {
            "always" => true,
            "on-failure" => status != 0,
            _ => false,
        };

        if should_restart {
            self.restart_count = self.restart_count.saturating_add(1);

            if self.last_start.elapsed().as_secs() > 60 {
                self.current_delay = self.config.restart_delay;
                self.restart_count = 0;
            } else {
                self.current_delay = self
                    .current_delay
                    .max(1)
                    .saturating_mul(2)
                    .min(self.config.restart_max_delay.max(1));
            }

            crate::logging::log(&format!(
                "  Service '{}' exited (status {}), restarting in {}s (attempt {})",
                self.config.name, status, self.current_delay, self.restart_count
            ));
            self.state = ServiceState::Starting;
            true
        } else {
            self.state = if status == 0 {
                ServiceState::Stopped
            } else {
                ServiceState::Failed
            };
            false
        }
    }
}

/// Decode Linux waitpid(2) status into `(exit_code, term_sig)`.
pub fn decode_wait_status(status: i32) -> (i32, i32) {
    if (status & 0x7f) == 0 {
        (((status >> 8) & 0xff) as i32, 0)
    } else {
        let sig = status & 0x7f;
        (128 + sig, sig)
    }
}

/// Open per-service log file with 0640 permissions, falling back to RAM (`/run/rust-init/log`)
/// on read-only root filesystems.
fn attach_fallback_log_stdio(command: &mut std::process::Command, name: &str) {
    let log_file = open_log_file_with_ram_fallback(name);
    if let Some(file) = log_file {
        if let Ok(err_file) = file.try_clone() {
            command.stdout(std::process::Stdio::from(file));
            command.stderr(std::process::Stdio::from(err_file));
        }
    }
}

fn open_log_file_with_ram_fallback(name: &str) -> Option<std::fs::File> {
    let _ = std::fs::create_dir_all("/var/log");
    let primary = format!("/var/log/{name}.log");
    if let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(&primary)
    {
        return Some(file);
    }

    let _ = std::fs::create_dir_all("/run/rust-init/log");
    let fallback = format!("/run/rust-init/log/{name}.log");
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(&fallback)
        .ok()
}

pub(crate) fn parse_exec_argv(exec: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = exec.chars().peekable();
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
                    out.push(std::mem::take(&mut current));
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

/// [H-04] Look up UID and GID for a username and optional group from `/etc/passwd` & `/etc/group`.
pub fn resolve_service_credentials(user: &str, group: &str) -> Result<Option<(u32, u32)>, String> {
    if user.is_empty() && group.is_empty() {
        return Ok(None);
    }
    let (uid, mut gid) = if !user.is_empty() {
        lookup_uid_gid(user)
            .ok_or_else(|| format!("cannot resolve configured user '{user}'; refusing to start"))?
    } else {
        (0, 0)
    };
    if !group.is_empty() {
        gid = lookup_gid(group)
            .ok_or_else(|| format!("cannot resolve configured group '{group}'; refusing to start"))?;
    }
    Ok(Some((uid, gid)))
}

fn lookup_uid_gid(user: &str) -> Option<(u32, u32)> {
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

fn lookup_gid(group: &str) -> Option<u32> {
    if let Ok(gid) = group.parse::<u32>() {
        return Some(gid);
    }
    let text = std::fs::read_to_string("/etc/group").ok()?;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 3 && fields[0] == group {
            return fields[2].parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{decode_wait_status, parse_exec_argv, resolve_service_credentials};

    #[test]
    fn unknown_service_user_does_not_fall_back_to_root() {
        assert_eq!(resolve_service_credentials("", "").unwrap(), None);
        assert!(resolve_service_credentials(
            &format!("__rust_init_missing_user_{}", std::process::id()),
            ""
        )
        .is_err());
        assert!(resolve_service_credentials(
            "",
            &format!("__rust_init_missing_group_{}", std::process::id())
        )
        .is_err());
    }

    #[test]
    fn parse_exec_preserves_empty_quoted_arguments() {
        assert_eq!(
            parse_exec_argv("/usr/bin/example '' \"\" a\"\"b").unwrap(),
            vec!["/usr/bin/example", "", "", "ab"]
        );
    }

    #[test]
    fn parse_exec_handles_quotes() {
        let argv = parse_exec_argv("/bin/sh -c 'echo hello world'").unwrap();
        assert_eq!(argv, vec!["/bin/sh", "-c", "echo hello world"]);
    }

    #[test]
    fn parse_exec_handles_escaped_spaces() {
        let argv = parse_exec_argv("/usr/bin/printf hello\\ world").unwrap();
        assert_eq!(argv, vec!["/usr/bin/printf", "hello world"]);
    }

    #[test]
    fn parse_exec_rejects_unterminated_quotes() {
        assert!(parse_exec_argv("echo 'unterminated").is_err());
    }

    #[test]
    fn decodes_exit_and_signal_wait_statuses() {
        assert_eq!(decode_wait_status(0), (0, 0));
        assert_eq!(decode_wait_status(42 << 8), (42, 0));
        assert_eq!(decode_wait_status(15), (143, 15));
    }
}
