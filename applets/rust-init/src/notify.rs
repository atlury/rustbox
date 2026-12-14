use crate::prelude::*;
/// Readiness notification protocol — systemd-compatible NOTIFY_SOCKET.
///
/// Services can signal readiness by:
/// 1. Writing "READY=1" to the NOTIFY_SOCKET unix socket
/// 2. Writing their main PID with "MAINPID=<pid>"
/// 3. Sending status with "STATUS=Serving 42 connections"
///
/// Each socket is mode 0600 (and chown'd to the service's UID/GID when non-root)
/// inside `/run/rust-init/notify` (0711), preventing cross-service spoofing.

use alloc::collections::BTreeMap;
use alloc::ffi::CString;
use linux::RawFd;
use linux::net::UnixDatagram;

const NOTIFY_DIR: &str = "/run/rust-init/notify";
const MAX_DATAGRAMS_PER_POLL: usize = 64;

#[derive(Debug, Clone)]
pub struct NotifyEvent {
    pub service_name: String,
    pub ready: bool,
    pub main_pid: Option<u32>,
}

pub struct NotifyManager {
    sockets: BTreeMap<String, (UnixDatagram, rustbox_init_core::Notification)>,
}

impl Drop for NotifyManager {
    fn drop(&mut self) {
        self.clear();
    }
}

impl NotifyManager {
    pub fn new() -> Self {
        let _ = linux::fs::create_dir_all(NOTIFY_DIR);
        let _ = linux::fs::set_permissions(NOTIFY_DIR, linux::fs::Permissions::from_mode(0o711));
        Self {
            sockets: BTreeMap::new(),
        }
    }

    /// Create a per-service notification socket owned by `owner` (or root if `None`),
    /// mode 0600 so unprivileged services can only signal their own socket.
    pub fn register(
        &mut self,
        service_name: &str,
        owner: Option<(u32, u32)>,
    ) -> Result<String, String> {
        if !crate::config::is_valid_service_name(service_name) {
            return Err(format!("invalid service name for notify: {service_name}"));
        }
        let _ = linux::fs::create_dir_all(NOTIFY_DIR);
        let _ = linux::fs::set_permissions(NOTIFY_DIR, linux::fs::Permissions::from_mode(0o711));

        let sock_path = format!("{}/{}", NOTIFY_DIR, service_name);
        let _ = linux::fs::remove_file(&sock_path);

        let sock = UnixDatagram::bind(&sock_path)
            .map_err(|e| format!("bind notify socket {sock_path}: {e}"))?;
        let _ = linux::fs::set_permissions(&sock_path, linux::fs::Permissions::from_mode(0o600));
        if let Some((uid, gid)) = owner {
            if let Ok(c_path) = CString::new(sock_path.as_str()) {
                let _ = crate::syscall::chown_path(&c_path, uid, gid);
            }
        }

        sock.0.nonblocking()
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        self.sockets.insert(service_name.to_string(), (sock, Default::default()));

        Ok(sock_path)
    }

    pub fn poll_fds(&self) -> impl Iterator<Item = (&str, RawFd)> + '_ {
        self.sockets
            .iter()
            .map(|(name, (socket, _))| (name.as_str(), socket.0.as_raw_fd()))
    }

    /// Drain only the service reported by poll. The per-socket budget keeps
    /// a busy sender from monopolizing the supervisor.
    pub fn drain(&mut self, name: &str, events: &mut Vec<NotifyEvent>) {
        let Some((sock, state)) = self.sockets.get_mut(name) else { return };
        let mut buf = [0u8; 4096];
        for _ in 0..MAX_DATAGRAMS_PER_POLL {
            let Ok(n) = sock.recv(&mut buf) else { return };
            let (ready, main_pid) = state.receive(&String::from_utf8_lossy(&buf[..n]));
            if ready {
                crate::logging::log(&format!("  Service '{name}' is ready (notify)"));
            }
            if ready || main_pid.is_some() {
                events.push(NotifyEvent { service_name: name.into(), ready, main_pid });
            }
        }
        if sock.recv(&mut buf).is_ok() {
            crate::logging::log(&format!("  WARNING: closing flooded NOTIFY_SOCKET for '{name}'"));
            self.unregister(name);
        }
    }

    #[allow(dead_code)]
    pub fn get_status(&self, name: &str) -> Option<&str> {
        self.sockets.get(name)?.1.status.as_deref()
    }

    /// Cleanup socket for a stopped service
    pub fn unregister(&mut self, service_name: &str) {
        self.sockets.remove(service_name);
        let sock_path = format!("{}/{}", NOTIFY_DIR, service_name);
        let _ = linux::fs::remove_file(&sock_path);
    }

    /// Close all notify sockets before shutdown/unmount.
    pub fn clear(&mut self) {
        let names: Vec<String> = self.sockets.keys().cloned().collect();
        for name in names {
            self.unregister(&name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_is_local_to_the_polled_registration() {
        let mut manager = NotifyManager { sockets: BTreeMap::new() };
        let mut senders = Vec::new();
        for name in ["a", "b"] {
            let (rx, tx) = UnixDatagram::pair().unwrap();
            rx.0.nonblocking().unwrap();
            manager.sockets.insert(name.into(), (rx, Default::default()));
            tx.0.write(b"STATUS=busy\nREADY=1").unwrap();
            senders.push(tx);
        }
        let mut events = Vec::new();
        manager.drain("a", &mut events);
        assert_eq!(events.len(), 1);
        assert!(events[0].ready);
        assert_eq!(manager.get_status("a"), Some("busy"));
        assert_eq!(manager.get_status("b"), None);
        senders[0].0.write(b"READY=1\nSTATUS=idle").unwrap();
        manager.drain("a", &mut events);
        assert_eq!(events.len(), 1);
        assert_eq!(manager.get_status("a"), Some("idle"));
        manager.drain("b", &mut events);
        assert_eq!(events[1].service_name, "b");
        manager.sockets.clear();
    }
}
