/// Socket activation — listen on a socket and start services on demand.
///
/// When a service has `socket = "0.0.0.0:8080"`, rust-init:
/// 1. Creates the listening socket at boot
/// 2. Waits for a connection in `poll(2)`
/// 3. Starts the service, passing the socket fd as fd 3 (`LISTEN_FDS=1`)
/// 4. Applies cooldown backoff on activation failure to prevent 100% CPU busy-spins.

use std::collections::HashMap;
use std::io;
use std::net::TcpListener;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

/// Active socket listeners waiting for connections
pub struct SocketManager {
    listeners: HashMap<String, SocketEntry>,
}

struct SocketEntry {
    listener: Listener,
    unix_path: Option<String>,
    started: bool,
    cooldown_until: Option<Instant>,
}

enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

impl Listener {
    fn as_raw_fd(&self) -> i32 {
        match self {
            Self::Tcp(listener) => listener.as_raw_fd(),
            Self::Unix(listener) => listener.as_raw_fd(),
        }
    }
}

impl Drop for SocketManager {
    fn drop(&mut self) {
        self.clear();
    }
}

impl SocketManager {
    pub fn new() -> Self {
        Self {
            listeners: HashMap::new(),
        }
    }

    /// Register a socket for a service (called at boot or reload)
    pub fn register(&mut self, service_name: &str, addr: &str) -> Result<(), String> {
        // Ensure any previous listener for the same service is closed first (avoids EADDRINUSE on reload).
        self.unregister(service_name);

        let (listener, unix_path) = if let Some(path) = addr.strip_prefix("unix:") {
            let _ = std::fs::remove_file(path);
            let listener = UnixListener::bind(path)
                .map_err(|e| format!("bind {addr} for {service_name}: {e}"))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("set_nonblocking: {e}"))?;
            (Listener::Unix(listener), Some(path.to_string()))
        } else {
            let listener = TcpListener::bind(addr)
                .map_err(|e| format!("bind {addr} for {service_name}: {e}"))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("set_nonblocking: {e}"))?;
            (Listener::Tcp(listener), None)
        };

        crate::logging::log(&format!("  Socket {addr} registered for '{service_name}'"));

        self.listeners.insert(
            service_name.to_string(),
            SocketEntry {
                listener,
                unix_path,
                started: false,
                cooldown_until: None,
            },
        );

        Ok(())
    }

    /// Close and remove the listener for a service (used on reload/shutdown/error).
    pub fn unregister(&mut self, service_name: &str) {
        if let Some(entry) = self.listeners.remove(service_name) {
            drop(entry.listener);
            if let Some(path) = entry.unix_path {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Release all listeners before unmount/shutdown.
    pub fn clear(&mut self) {
        for (_, entry) in self.listeners.drain() {
            drop(entry.listener);
            if let Some(path) = entry.unix_path {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Return `(service_name, raw_fd)` for every registered listener that is not yet
    /// started and not in failure cooldown, for event-driven `poll(2)`.
    pub fn poll_fds(&self) -> Vec<(String, i32)> {
        let now = Instant::now();
        self.listeners
            .iter()
            .filter(|(_, entry)| {
                !entry.started && entry.cooldown_until.map_or(true, |until| now >= until)
            })
            .map(|(name, entry)| (name.clone(), entry.listener.as_raw_fd()))
            .collect()
    }

    /// Earliest remaining cooldown (ms) for any listener awaiting re-arming.
    pub fn next_cooldown_ms(&self) -> Option<u64> {
        let now = Instant::now();
        let mut best: Option<u64> = None;
        for entry in self.listeners.values() {
            if !entry.started {
                if let Some(until) = entry.cooldown_until {
                    let rem = until.saturating_duration_since(now).as_millis() as u64;
                    best = Some(best.map_or(rem, |b| b.min(rem)));
                }
            }
        }
        best
    }

    /// Mark a socket-activated service as triggered after `poll(2)` reported `POLLIN`.
    pub fn mark_triggered(&mut self, service_name: &str) -> bool {
        if let Some(entry) = self.listeners.get_mut(service_name) {
            if !entry.started {
                crate::logging::log(&format!(
                    "  Socket activation: connection pending → starting '{service_name}'"
                ));
                entry.started = true;
                entry.cooldown_until = None;
                return true;
            }
        }
        false
    }

    /// Get the listener fd for a service (to pass to the service process)
    pub fn get_listener_fd(&self, service_name: &str) -> Option<i32> {
        self.listeners.get(service_name).map(|e| e.listener.as_raw_fd())
    }

    /// Re-arm a socket-activated service with an optional backoff cooldown so failed
    /// spawns or unaccepted backlogs cannot busy-spin `poll(2)` at 100% CPU.
    pub fn reset_with_backoff(&mut self, service_name: &str, backoff: Duration) {
        if let Some(entry) = self.listeners.get_mut(service_name) {
            entry.started = false;
            entry.cooldown_until = if backoff.is_zero() {
                None
            } else {
                Some(Instant::now() + backoff)
            };
        }
    }
}

/// Duplicate a socket fd to fd 3 for the child process.
/// 100% async-signal-safe (zero heap allocations, zero mutex locks) for `pre_exec`.
pub fn prepare_socket_fd(listener_fd: i32) -> io::Result<()> {
    crate::syscall::dup2_inheritable(listener_fd, 3)?;
    if listener_fd != 3 {
        crate::syscall::close_fd(listener_fd)?;
    }
    Ok(())
}
