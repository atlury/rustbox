use crate::prelude::*;
/// Socket activation — listen on a socket and start services on demand.
use linux::net::{TcpListener, UnixListener};
use linux::time::{Duration, Instant};

pub struct SocketManager {
    listeners: Vec<(String, SocketEntry)>,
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
            Self::Tcp(l) => l.0.as_raw_fd(),
            Self::Unix(l) => l.0.as_raw_fd(),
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
        Self { listeners: Vec::new() }
    }

    fn find(&self, name: &str) -> Result<usize, usize> {
        self.listeners.binary_search_by(|(k, _)| k.as_str().cmp(name))
    }

    pub fn register(&mut self, service_name: &str, addr: &str) -> Result<(), String> {
        self.unregister(service_name);
        let (listener, unix_path) = if let Some(path) = addr.strip_prefix("unix:") {
            let _ = linux::fs::remove_file(path);
            let l = UnixListener::bind(path)
                .map_err(|e| format!("bind {addr} for {service_name}: {e}"))?;
            l.0.nonblocking().map_err(|e| format!("set_nonblocking: {e}"))?;
            (Listener::Unix(l), Some(path.to_string()))
        } else {
            let l = TcpListener::bind(addr)
                .map_err(|e| format!("bind {addr} for {service_name}: {e}"))?;
            l.0.nonblocking().map_err(|e| format!("set_nonblocking: {e}"))?;
            (Listener::Tcp(l), None)
        };
        crate::logging::log(&format!("  Socket {addr} registered for '{service_name}'"));
        let entry = SocketEntry { listener, unix_path, started: false, cooldown: None };
        match self.find(service_name) {
            Ok(i) => self.listeners[i].1 = entry,
            Err(i) => self.listeners.insert(i, (service_name.to_string(), entry)),
        }
        Ok(())
    }

    pub fn unregister(&mut self, service_name: &str) {
        if let Ok(i) = self.find(service_name) {
            let (_, entry) = self.listeners.remove(i);
            drop(entry.listener);
            if let Some(path) = entry.unix_path {
                let _ = linux::fs::remove_file(path);
            }
        }
    }

    pub fn clear(&mut self) {
        for (_, entry) in core::mem::take(&mut self.listeners) {
            drop(entry.listener);
            if let Some(path) = entry.unix_path {
                let _ = linux::fs::remove_file(path);
            }
        }
    }

    pub fn prepare_poll<'a>(&'a self, now: Instant, mut add: impl FnMut(&'a str, i32)) -> Option<u64> {
        self.listeners
            .iter()
            .filter_map(|(name, entry)| {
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
            })
            .min()
    }

    pub fn mark_triggered(&mut self, service_name: &str) -> bool {
        if let Ok(i) = self.find(service_name) {
            let entry = &mut self.listeners[i].1;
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

    pub fn get_listener_fd(&self, service_name: &str) -> Option<i32> {
        self.find(service_name).ok().map(|i| self.listeners[i].1.listener.as_raw_fd())
    }

    pub fn reset_with_backoff(&mut self, service_name: &str, backoff: Duration) {
        if let Ok(i) = self.find(service_name) {
            let entry = &mut self.listeners[i].1;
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
        let start = sockets.listeners[sockets.find("unit").unwrap()].1.cooldown.unwrap().0;
        assert_eq!(sockets.prepare_poll(start, |_, _| panic!()), Some(u64::MAX));
        sockets.reset_with_backoff("unit", Duration::from_secs(2));
        let start = sockets.listeners[sockets.find("unit").unwrap()].1.cooldown.unwrap().0;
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
