use crate::prelude::*;
/// Real POSIX signal handling + self-pipe + SO_PEERCRED request/reply control socket.
///
/// Async-signal-safe handlers preserve `errno` and write a 1-byte wakeup to an
/// `O_NONBLOCK | O_CLOEXEC` self-pipe so PID 1's single-threaded `poll(2)` loop reacts
/// immediately to `SIGCHLD`, `SIGTERM`, `SIGINT` (Ctrl-Alt-Del), and `SIGHUP`.
///
/// `/run/rust-init/ctl.sock` provides a non-blocking, bounded request/reply Unix stream
/// protocol authenticated with kernel `SO_PEERCRED`:
/// - Any local user may query live RAM state (`ps`, `ping`).
/// - Only root (`uid == 0`) may mutate state (`start`, `stop`, `restart`, `reload`,
///   `shutdown`, `reboot`, `commit`).

use core::ffi::c_int;
use linux::RawFd;
use linux::net::{UnixListener, UnixStream};
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use linux::time::{Duration, Instant};

static SELFPIPE_RD: AtomicI32 = AtomicI32::new(-1);
static SELFPIPE_WR: AtomicI32 = AtomicI32::new(-1);
static REAL_PID1: AtomicBool = AtomicBool::new(false);
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static REBOOT: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);
static CHLD_PENDING: AtomicBool = AtomicBool::new(false);

const TRIGGER_DIR: &str = "/run/rust-init";
pub const CTL_SOCKET: &str = "/run/rust-init/ctl.sock";

const MAX_CTL_CLIENTS: usize = 16;
const MAX_NONROOT_CLIENTS: usize = 4;
const MAX_PER_UID_CLIENTS: usize = 2;
const MAX_CTL_REQ_BYTES: usize = 256;
const MAX_CTL_RESP_BYTES: u64 = 64 * 1024;
const CTL_CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const CTL_ACCEPT_COOLDOWN: Duration = Duration::from_millis(50);

/// Async-signal-safe handler: preserves `errno`, records atomic flag, and writes
/// a 1-byte non-blocking wakeup to the self-pipe.
extern "C" fn handle_signal(sig: c_int) {
    let saved_errno = crate::syscall::get_errno();
    match sig {
        crate::syscall::SIGCHLD => {
            CHLD_PENDING.store(true, Ordering::Release);
        }
        crate::syscall::SIGINT => {
            // Linux sends SIGINT to PID 1 on Ctrl-Alt-Del after LINUX_REBOOT_CMD_CAD_OFF.
            if REAL_PID1.load(Ordering::Acquire) {
                REBOOT.store(true, Ordering::Release);
            }
            SHUTDOWN.store(true, Ordering::Release);
        }
        crate::syscall::SIGTERM | crate::syscall::SIGUSR1 | crate::syscall::SIGUSR2 => {
            SHUTDOWN.store(true, Ordering::Release);
        }
        crate::syscall::SIGHUP => {
            RELOAD.store(true, Ordering::Release);
        }
        _ => {
            crate::syscall::set_errno(saved_errno);
            return;
        }
    }

    let wr = SELFPIPE_WR.load(Ordering::Acquire);
    if wr >= 0 {
        let byte = [sig as u8];
        crate::syscall::write_raw_nonblock(wr, &byte);
    }
    crate::syscall::set_errno(saved_errno);
}

/// No-op SIGPIPE handler — avoids SIG_IGN inheritance across execve (which breaks
/// child pipelines like `yes | head`), while preventing broken pipes from killing PID 1.
extern "C" fn handle_sigpipe(_sig: c_int) {}

/// Initialize `/run/rust-init` (0755 root-owned), create the self-pipe, unblock inherited
/// signals, disable instant Ctrl-Alt-Del reboot on real PID 1, and install signal handlers.
pub fn setup_signal_handlers() {
    let _ = linux::fs::create_dir_all(TRIGGER_DIR);
    let _ = linux::fs::set_permissions(TRIGGER_DIR, linux::fs::Permissions::from_mode(0o755));

    if SELFPIPE_RD.load(Ordering::Acquire) < 0 {
        create_selfpipe();
    }

    if linux::process::id() == 1 && crate::syscall::disable_ctrl_alt_del().is_ok() {
        REAL_PID1.store(true, Ordering::Release);
    }

    crate::syscall::unblock_all_signals();

    for sig in [
        crate::syscall::SIGCHLD,
        crate::syscall::SIGINT,
        crate::syscall::SIGTERM,
        crate::syscall::SIGHUP,
        crate::syscall::SIGUSR1,
        crate::syscall::SIGUSR2,
    ] {
        let _ = crate::syscall::install_signal_handler(sig, handle_signal);
    }
    let _ = crate::syscall::install_signal_handler(crate::syscall::SIGPIPE, handle_sigpipe);
}

fn create_selfpipe() {
    if let Ok((rd, wr)) = crate::syscall::pipe2_flags(
        crate::syscall::O_NONBLOCK | crate::syscall::O_CLOEXEC,
    ) {
        if SELFPIPE_RD
            .compare_exchange(-1, rd, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            SELFPIPE_WR.store(wr, Ordering::Release);
        } else {
            let _ = crate::syscall::close_fd(rd);
            let _ = crate::syscall::close_fd(wr);
        }
    }
}

/// Recreate the self-pipe if `poll(2)` ever reports `POLLERR`/`POLLHUP`/`POLLNVAL`.
pub fn reset_selfpipe() {
    let old_wr = SELFPIPE_WR.swap(-1, Ordering::AcqRel);
    let old_rd = SELFPIPE_RD.swap(-1, Ordering::AcqRel);
    if old_wr >= 0 {
        let _ = crate::syscall::close_fd(old_wr);
    }
    if old_rd >= 0 {
        let _ = crate::syscall::close_fd(old_rd);
    }
    create_selfpipe();
}

pub fn selfpipe_read_fd() -> Option<RawFd> {
    let fd = SELFPIPE_RD.load(Ordering::Acquire);
    if fd >= 0 { Some(fd) } else { None }
}

pub fn drain_selfpipe() {
    let Some(rd) = selfpipe_read_fd() else { return };
    let mut buf = [0u8; 64];
    for _ in 0..1024 {
        match crate::syscall::read_raw(rd, &mut buf) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(_) => break,
        }
    }
}

#[allow(dead_code)]
pub fn take_chld_pending() -> bool {
    CHLD_PENDING.swap(false, Ordering::Acquire)
}

pub fn request_shutdown_flag(reboot: bool) {
    if reboot {
        REBOOT.store(true, Ordering::Release);
    }
    SHUTDOWN.store(true, Ordering::Release);
}

pub fn reload_requested() -> bool {
    RELOAD.swap(false, Ordering::Acquire)
}

/// [R6-03] Consume-on-read for consistent semantics across signals and trigger files.
pub fn shutdown_requested() -> bool {
    let path = format!("{}/shutdown", TRIGGER_DIR);
    if linux::fs::Path::new(&path).exists() {
        let _ = linux::fs::remove_file(&path);
        SHUTDOWN.store(true, Ordering::Release);
    }
    SHUTDOWN.swap(false, Ordering::Acquire)
}

pub fn reboot_requested() -> bool {
    let path = format!("{}/reboot", TRIGGER_DIR);
    if linux::fs::Path::new(&path).exists() {
        let _ = linux::fs::remove_file(&path);
        REBOOT.store(true, Ordering::Release);
    }
    REBOOT.swap(false, Ordering::Acquire)
}

pub fn commit_requested() -> bool {
    let path = format!("{}/commit", TRIGGER_DIR);
    if linux::fs::Path::new(&path).exists() {
        let _ = linux::fs::remove_file(&path);
        return true;
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
pub enum ControlError {
    /// PID 1 is running and explicitly rejected the command (do NOT fall back to trigger files).
    Rejected(String),
    /// Control socket is unavailable (PID 1 not listening yet or test environment).
    Unavailable(String),
}

impl core::fmt::Display for ControlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Rejected(msg) | Self::Unavailable(msg) => f.write_str(msg),
        }
    }
}

pub fn trigger_shutdown() -> Result<(), String> {
    match send_control_request("shutdown") {
        Ok(_) => Ok(()),
        Err(ControlError::Rejected(msg)) => Err(msg),
        Err(ControlError::Unavailable(_)) => {
            linux::fs::write(format!("{}/shutdown", TRIGGER_DIR), "").map_err(|e| e.to_string())
        }
    }
}

pub fn trigger_reboot() -> Result<(), String> {
    match linux::fs::remove_file(format!("{}/tryboot", TRIGGER_DIR)) {
        Ok(()) => {}
        Err(e) if e.kind() == linux::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    match send_control_request("reboot") {
        Ok(_) => Ok(()),
        Err(ControlError::Rejected(msg)) => Err(msg),
        Err(ControlError::Unavailable(_)) => {
            linux::fs::write(format!("{}/reboot", TRIGGER_DIR), "").map_err(|e| e.to_string())?;
            linux::fs::write(format!("{}/shutdown", TRIGGER_DIR), "").map_err(|e| e.to_string())
        }
    }
}

#[allow(dead_code)]
pub fn trigger_commit() {
    if matches!(
        send_control_request("commit"),
        Err(ControlError::Unavailable(_))
    ) {
        let _ = linux::fs::write(format!("{}/commit", TRIGGER_DIR), "");
    }
}

struct ControlClient {
    stream: UnixStream,
    peer_uid: u32,
    buf: [u8; MAX_CTL_REQ_BYTES],
    len: usize,
    accepted_at: Instant,
}

/// Completed request ready for Supervisor dispatch + immediate non-blocking reply.
pub struct ControlRequest {
    pub cmd: String,
    pub peer_uid: u32,
    stream: UnixStream,
}

impl ControlRequest {
    /// Send a clean `OK\n<body>` or `ERR <msg>\n` reply without ever blocking PID 1.
    pub fn reply(mut self, ok: bool, body: &str) {
        if ok {
            if body.is_empty() {
                write_slices_nonblock(&mut self.stream, &[b"OK\n"]);
            } else if body.contains('\n') {
                write_slices_nonblock(&mut self.stream, &[b"OK\n", body.as_bytes()]);
            } else {
                write_slices_nonblock(&mut self.stream, &[b"OK ", body.as_bytes(), b"\n"]);
            }
        } else {
            write_slices_nonblock(&mut self.stream, &[b"ERR ", body.as_bytes(), b"\n"]);
        }
    }
}

fn write_reply_nonblock(stream: &mut UnixStream, data: &[u8]) {
    write_slices_nonblock(stream, &[data]);
}

fn write_slices_nonblock(stream: &mut UnixStream, slices: &[&[u8]]) {
    let deadline = Instant::now() + Duration::from_millis(4);
    for &slice in slices {
        let mut data = slice;
        while !data.is_empty() {
            match stream.write(data) {
                Ok(0) => return,
                Ok(n) => data = &data[n..],
                Err(ref e) if e.kind() == linux::io::ErrorKind::Interrupted => continue,
                Err(ref e) if e.kind() == linux::io::ErrorKind::WouldBlock => {
                    let now = Instant::now();
                    if now >= deadline {
                        return;
                    }
                    let rem = (deadline - now).as_millis().clamp(1, 4) as i32;
                    let mut pfd = [crate::syscall::PollFd {
                        fd: stream.as_raw_fd(),
                        events: 0x0004, // POLLOUT
                        revents: 0,
                    }];
                    if crate::syscall::poll_fds(&mut pfd, rem).unwrap_or(0) <= 0 {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }
}

/// Non-blocking, bounded, `SO_PEERCRED`-authenticated Unix stream control server.
/// Reserves slots for root (`uid == 0`) by capping non-root concurrency and evicting
/// non-root clients when root connects so unprivileged local users can never lock out root.
pub struct ControlServer {
    listener: UnixListener,
    path: String,
    clients: Vec<ControlClient>,
    accept_cooldown_until: Option<Instant>,
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.clients.clear();
        let _ = linux::fs::remove_file(&self.path);
    }
}

impl ControlServer {
    pub fn bind() -> Result<Self, String> {
        Self::bind_at(CTL_SOCKET)
    }

    pub fn bind_at(path: &str) -> Result<Self, String> {
        if let Some(parent) = linux::fs::Path::new(path).parent() {
            let _ = linux::fs::create_dir_all(parent);
        }
        let _ = linux::fs::remove_file(path);
        let listener = UnixListener::bind(path).map_err(|e| format!("bind {path}: {e}"))?;
        // 0666 allows non-root `rust-init ps` queries; mutating commands enforce
        // `peer_uid == 0` via kernel `SO_PEERCRED` and non-root slots are strictly capped.
        let _ = linux::fs::set_permissions(path, linux::fs::Permissions::from_mode(0o666));
        listener
            .0.nonblocking()
            .map_err(|e| format!("set_nonblocking {path}: {e}"))?;
        Ok(Self {
            listener,
            path: path.to_string(),
            clients: Vec::with_capacity(MAX_CTL_CLIENTS),
            accept_cooldown_until: None,
        })
    }

    pub fn listener_fd(&self) -> RawFd {
        self.listener.0.as_raw_fd()
    }

    /// Returns false briefly during connect-flood / EMFILE cooldown so `poll(2)` cannot spin at 100% CPU.
    pub fn listener_ready_for_poll(&self) -> bool {
        self.accept_cooldown_until
            .map_or(true, |until| Instant::now() >= until)
    }

    pub fn client_fds(&self) -> impl Iterator<Item = RawFd> + '_ {
        self.clients.iter().map(|c| c.stream.as_raw_fd())
    }

    pub fn has_clients(&self) -> bool {
        !self.clients.is_empty()
    }

    /// Return ms until the next client timeout or accept cooldown expires.
    pub fn next_timeout_ms(&self) -> Option<u64> {
        let now = Instant::now();
        let mut best: Option<u64> = self
            .clients
            .iter()
            .map(|c| {
                CTL_CLIENT_TIMEOUT
                    .saturating_sub(now.duration_since(c.accepted_at))
                    .as_millis() as u64
            })
            .min()
            .map(|ms| ms.max(10));

        if let Some(until) = self.accept_cooldown_until {
            let rem = until.duration_since(now).as_millis() as u64;
            let rem = rem.max(10);
            best = Some(best.map_or(rem, |b| b.min(rem)));
        }
        best
    }

    /// Evict slow/idle clients older than `CTL_CLIENT_TIMEOUT`.
    pub fn expire_idle_clients(&mut self) {
        let now = Instant::now();
        self.clients
            .retain(|c| now.duration_since(c.accepted_at) < CTL_CLIENT_TIMEOUT);
        if self
            .accept_cooldown_until
            .is_some_and(|until| now >= until)
        {
            self.accept_cooldown_until = None;
        }
    }

    /// Accept up to `MAX_CTL_CLIENTS` pending connections without blocking.
    /// Sets `O_NONBLOCK` and checks `SO_PEERCRED` BEFORE slot limits so root can never
    /// be locked out by non-root clients, and applies a brief cooldown on connect floods.
    pub fn accept_pending(&mut self) {
        self.expire_idle_clients();
        if !self.listener_ready_for_poll() {
            return;
        }

        let mut accepted_in_tick = 0usize;
        for _ in 0..MAX_CTL_CLIENTS {
            match self.listener.accept() {
                Ok(mut stream) => {
                    accepted_in_tick += 1;
                    // CRITICAL: always set O_NONBLOCK before any write or read!
                    if stream.nonblocking().is_err() {
                        continue;
                    }
                    let Ok(cred) = crate::syscall::peer_credentials(stream.as_raw_fd()) else {
                        write_reply_nonblock(&mut stream, b"ERR credential lookup failed\n");
                        continue;
                    };

                    if cred.uid == 0 {
                        // Root ALWAYS gets a slot: evict the oldest non-root client if full.
                        if self.clients.len() >= MAX_CTL_CLIENTS {
                            if let Some(pos) = self.clients.iter().position(|c| c.peer_uid != 0) {
                                self.clients.remove(pos);
                            } else {
                                write_reply_nonblock(&mut stream, b"ERR busy\n");
                                continue;
                            }
                        }
                    } else {
                        let nonroot_total =
                            self.clients.iter().filter(|c| c.peer_uid != 0).count();
                        let same_uid = self
                            .clients
                            .iter()
                            .filter(|c| c.peer_uid == cred.uid)
                            .count();
                        if nonroot_total >= MAX_NONROOT_CLIENTS
                            || same_uid >= MAX_PER_UID_CLIENTS
                            || self.clients.len() >= MAX_CTL_CLIENTS
                        {
                            write_reply_nonblock(&mut stream, b"ERR busy\n");
                            continue;
                        }
                    }

                    self.clients.push(ControlClient {
                        stream,
                        peer_uid: cred.uid,
                        buf: [0u8; MAX_CTL_REQ_BYTES],
                        len: 0,
                        accepted_at: Instant::now(),
                    });
                }
                Err(ref e) if e.kind() == linux::io::ErrorKind::WouldBlock => break,
                Err(ref e) if matches!(e.raw_os_error(), Some(23 | 24 /* ENFILE | EMFILE */)) => {
                    self.accept_cooldown_until = Some(Instant::now() + CTL_ACCEPT_COOLDOWN);
                    break;
                }
                Err(_) => break,
            }
        }

        if accepted_in_tick >= MAX_CTL_CLIENTS {
            self.accept_cooldown_until = Some(Instant::now() + CTL_ACCEPT_COOLDOWN);
        }
    }

    /// Non-blocking drain of all connected clients; returns completed requests ready to execute.
    pub fn collect_ready_requests(&mut self) -> Vec<ControlRequest> {
        self.expire_idle_clients();
        let mut ready = Vec::new();
        let mut i = 0;

        while i < self.clients.len() {
            let mut done = false;
            let mut drop_client = false;
            let mut too_long = false;

            {
                let client = &mut self.clients[i];
                loop {
                    if client.len >= MAX_CTL_REQ_BYTES {
                        too_long = true;
                        drop_client = true;
                        break;
                    }
                    match client.stream.read(&mut client.buf[client.len..]) {
                        Ok(0) => {
                            if client.len > 0 {
                                done = true;
                            } else {
                                drop_client = true;
                            }
                            break;
                        }
                        Ok(n) => {
                            client.len += n;
                            if client.buf[..client.len].contains(&b'\n') {
                                done = true;
                                break;
                            }
                        }
                        Err(ref e) if e.kind() == linux::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == linux::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            drop_client = true;
                            break;
                        }
                    }
                }
            }

            if drop_client {
                let mut client = self.clients.swap_remove(i);
                if too_long {
                    write_reply_nonblock(&mut client.stream, b"ERR request too long\n");
                }
            } else if done {
                let client = self.clients.swap_remove(i);
                let line_end = client.buf[..client.len]
                    .iter()
                    .position(|&b| b == b'\n')
                    .unwrap_or(client.len);
                let cmd = String::from_utf8_lossy(&client.buf[..line_end])
                    .trim()
                    .to_string();
                ready.push(ControlRequest {
                    cmd,
                    peer_uid: client.peer_uid,
                    stream: client.stream,
                });
            } else {
                i += 1;
            }
        }

        ready
    }
}

/// Send a synchronous request over `/run/rust-init/ctl.sock` and parse PID 1's reply.
pub fn send_control_request(cmd: &str) -> Result<String, ControlError> {
    send_control_request_to(CTL_SOCKET, cmd)
}

pub fn send_control_request_to(path: &str, cmd: &str) -> Result<String, ControlError> {
    let stream = UnixStream::connect(path)
        .map_err(|e| ControlError::Unavailable(format!("connect {path}: {e}")))?;
    stream.timeouts(Duration::from_secs(3), Duration::from_secs(2))
        .map_err(|e| ControlError::Unavailable(format!("control timeout: {e}")))?;

    let wire = format!("{}\n", cmd.trim());
    stream
        .write_all(wire.as_bytes())
        .map_err(|e| ControlError::Unavailable(format!("write ctl: {e}")))?;
    let _ = stream.shutdown_write();

    let resp = stream.read_text(MAX_CTL_RESP_BYTES as usize)
        .map_err(|e| ControlError::Unavailable(format!("read ctl reply: {e}")))?;

    if let Some(rest) = resp.strip_prefix("OK\n") {
        Ok(rest.to_string())
    } else if let Some(rest) = resp.strip_prefix("OK ") {
        Ok(rest.trim_end().to_string())
    } else if resp.trim() == "OK" {
        Ok(String::new())
    } else if let Some(err) = resp.strip_prefix("ERR ") {
        let trimmed = err.trim().to_string();
        if trimmed == "busy" {
            Err(ControlError::Unavailable(trimmed))
        } else {
            Err(ControlError::Rejected(trimmed))
        }
    } else if resp.is_empty() {
        Err(ControlError::Unavailable("empty reply from rust-init".into()))
    } else {
        Err(ControlError::Rejected(resp.trim().to_string()))
    }
}

#[cfg(test)]
mod tests {
    use crate::prelude::*;
    use super::{
        ControlError, ControlServer, drain_selfpipe, selfpipe_read_fd, send_control_request_to,
        setup_signal_handlers,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn control_server_request_reply_and_peercred_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir()
            .join(format!(
                "rust-init-ctl-{}-{}.sock",
                std::process::id(),
                nanos
            ))
            .to_string_lossy()
            .to_string();

        let mut srv = ControlServer::bind_at(&path).unwrap();
        let client_path = path.clone();
        let handle = std::thread::spawn(move || send_control_request_to(&client_path, "ps"));

        let mut pfd = [crate::syscall::PollFd {
            fd: srv.listener_fd(),
            events: crate::syscall::POLLIN,
            revents: 0,
        }];
        assert!(crate::syscall::poll_fds(&mut pfd, 500).unwrap() > 0);
        srv.accept_pending();

        // Wait briefly for client bytes to arrive on the accepted non-blocking stream.
        let mut reqs = Vec::new();
        for _ in 0..20 {
            reqs = srv.collect_ready_requests();
            if !reqs.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(reqs.len(), 1);
        let req = reqs.pop().unwrap();
        assert_eq!(req.cmd, "ps");
        req.reply(true, "demo\trunning\t123\tdefault\t0\n");

        let reply = handle.join().unwrap().unwrap();
        assert_eq!(reply, "demo\trunning\t123\tdefault\t0\n");

        // Error rejection path
        let err_path = path.clone();
        let handle2 = std::thread::spawn(move || send_control_request_to(&err_path, "stop ghost"));
        assert!(crate::syscall::poll_fds(&mut pfd, 500).unwrap() > 0);
        srv.accept_pending();
        let mut reqs2 = Vec::new();
        for _ in 0..20 {
            reqs2 = srv.collect_ready_requests();
            if !reqs2.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        reqs2.pop().unwrap().reply(false, "unknown service 'ghost'");
        assert_eq!(
            handle2.join().unwrap(),
            Err(ControlError::Rejected("unknown service 'ghost'".into()))
        );
    }

    #[test]
    fn selfpipe_wakes_on_repeated_sigchld_and_sighup_preserving_errno() {
        setup_signal_handlers();
        let rd = selfpipe_read_fd().expect("self-pipe must be initialized");
        drain_selfpipe();

        let my_pid = std::process::id() as i32;
        for _ in 0..2 {
            crate::syscall::set_errno(42);
            crate::syscall::kill_process(my_pid, crate::syscall::SIGHUP).unwrap();
            assert_eq!(crate::syscall::get_errno(), 42);
            let mut pfd = [crate::syscall::PollFd {
                fd: rd,
                events: crate::syscall::POLLIN,
                revents: 0,
            }];
            let ready = crate::syscall::poll_fds(&mut pfd, 500).unwrap();
            assert!(ready > 0, "self-pipe did not wake on SIGHUP");
            drain_selfpipe();
            assert!(super::reload_requested());
        }
    }
}
