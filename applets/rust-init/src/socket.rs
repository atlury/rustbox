use crate::prelude::*;
/// Socket activation — listen on a socket and start services on demand.
///
/// When a service has `socket = "0.0.0.0:8080"`, rust-init:
/// 1. Creates the listening socket at boot
/// 2. Waits for a connection in `poll(2)`
/// 3. Starts the service, passing the socket fd as fd 3 (`LISTEN_FDS=1`)
/// 4. Applies cooldown backoff on activation failure to prevent 100% CPU busy-spins.

use alloc::collections::BTreeMap;
use linux::net::TcpListener;
use linux::net::UnixListener;
use linux::time::{Duration, Instant};

/// Active socket listeners waiting for connections
pub struct SocketManager {
    listeners: BTreeMap<String, SocketEntry>,
}

struct SocketEntry {
    listener: Listener,
    unix_path: Option<String>,
    started: bool,
    cooldown: Option<(Instant, Duration)>,
}

enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

impl Listener {
    fn as_raw_fd(&self) -> i32 {
        match self {
            Self::Tcp(listener) => listener.0.as_raw_fd(),
            Self::Unix(listener) => listener.0.as_raw_fd(),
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
            listeners: BTreeMap::new(),
        }
    }

    /// Register a socket for a service (called at boot or reload)
    pub fn register(&mut self, service_name: &str, addr: &str) -> Result<(), String> {
        // Ensure any previous listener for the same service is closed first (avoids EADDRINUSE on reload).
        self.unregister(service_name);

        let (listener, unix_path) = if let Some(path) = addr.strip_prefix("unix:") {
            let _ = linux::fs::remove_file(path);
            let listener = UnixListener::bind(path)
                .map_err(|e| format!("bind {addr} for {service_name}: {e}"))?;
            listener
                .0.nonblocking()
                .map_err(|e| format!("set_nonblocking: {e}"))?;
            (Listener::Unix(listener), Some(path.to_string()))
        } else {
            let listener = TcpListener::bind(addr)
                .map_err(|e| format!("bind {addr} for {service_name}: {e}"))?;
            listener
                .0.nonblocking()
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
                cooldown: None,
            },
        );

        Ok(())
    }

    /// Close and remove the listener for a service (used on reload/shutdown/error).
    pub fn unregister(&mut self, service_name: &str) {
        if let Some(entry) = self.listeners.remove(service_name) {
            drop(entry.listener);
            if let Some(path) = entry.unix_path {
                let _ = linux::fs::remove_file(path);
            }
        }
    }

    /// Release all listeners before unmount/shutdown.
    pub fn clear(&mut self) {
        for (_, entry) in core::mem::take(&mut self.listeners) {
            drop(entry.listener);
            if let Some(path) = entry.unix_path {
                let _ = linux::fs::remove_file(path);
            }
        }
    }

    /// Take one snapshot for both the poll set and its deadline. A listener
    /// that has finished cooling down needs only fd readiness, never a timer.
    pub fn prepare_poll<'a>(&'a self, now: Instant, mut add: impl FnMut(&'a str, i32)) -> Option<u64> {
        self.listeners.iter().filter_map(|(name, entry)| {
            if entry.started {
                return None;
            }
            if let Some((since, delay)) = entry.cooldown {
                let left = delay.saturating_sub(now.duration_since(since));
                if !left.is_zero() {
                    return Some(rustbox_init_core::poll_millis(left));
                }
            }
            add(name.as_str(), entry.listener.as_raw_fd());
            None
        }).min()
    }

    /// Mark a socket-activated service as triggered after `poll(2)` reported `POLLIN`.
    pub fn mark_triggered(&mut self, service_name: &str) -> bool {
        if let Some(entry) = self.listeners.get_mut(service_name) {
            if !entry.started {
                crate::logging::log(&format!(
                    "  Socket activation: connection pending → starting '{service_name}'"
                ));
                entry.started = true;
                entry.cooldown = None;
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
            entry.cooldown = (!backoff.is_zero()).then(|| (Instant::now(), backoff));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_expiry_arms_listener_without_periodic_wakeups() {
        let mut sockets = SocketManager::new();
        sockets.register("unit", "127.0.0.1:0").unwrap();
        let fd = sockets.get_listener_fd("unit").unwrap();
        sockets.reset_with_backoff("unit", Duration::MAX);
        let start = sockets.listeners["unit"].cooldown.unwrap().0;
        assert_eq!(sockets.prepare_poll(start, |_, _| panic!()), Some(u64::MAX));
        sockets.reset_with_backoff("unit", Duration::from_secs(2));
        let start = sockets.listeners["unit"].cooldown.unwrap().0;
        let end = start + Duration::from_secs(2);
        assert_eq!(sockets.prepare_poll(end - Duration::from_nanos(1), |_, _| panic!()), Some(1));
        for now in [end, end + Duration::from_secs(1)] {
            let mut ready = Vec::new();
            assert_eq!(sockets.prepare_poll(now, |n, f| ready.push((n, f))), None);
            assert_eq!(ready, [("unit".into(), fd)]);
        }
        assert!(sockets.mark_triggered("unit"));
        assert_eq!(sockets.prepare_poll(end, |_, _| panic!()), None);
    }
}
