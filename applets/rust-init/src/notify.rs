use crate::prelude::*;
/// Readiness notification protocol — systemd-compatible NOTIFY_SOCKET.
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
    sockets: Vec<(String, UnixDatagram, rustbox_init_core::Notification)>,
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
        Self { sockets: Vec::new() }
    }

    fn find(&self, name: &str) -> Result<usize, usize> {
        self.sockets.binary_search_by(|(k, _, _)| k.as_str().cmp(name))
    }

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

        let sock_path = format!("{NOTIFY_DIR}/{service_name}");
        let _ = linux::fs::remove_file(&sock_path);

        let sock = UnixDatagram::bind(&sock_path)
            .map_err(|e| format!("bind notify socket {sock_path}: {e}"))?;
        let _ = linux::fs::set_permissions(&sock_path, linux::fs::Permissions::from_mode(0o600));
        if let Some((uid, gid)) = owner {
            if let Ok(c_path) = CString::new(sock_path.as_str()) {
                let _ = crate::syscall::chown_path(&c_path, uid, gid);
            }
        }
        sock.0.nonblocking().map_err(|e| format!("set_nonblocking: {e}"))?;

        match self.find(service_name) {
            Ok(i) => self.sockets[i] = (service_name.to_string(), sock, Default::default()),
            Err(i) => self.sockets.insert(i, (service_name.to_string(), sock, Default::default())),
        }
        Ok(sock_path)
    }

    pub fn poll_fds(&self) -> impl Iterator<Item = (&str, RawFd)> + '_ {
        self.sockets.iter().map(|(name, socket, _)| (name.as_str(), socket.0.as_raw_fd()))
    }

    pub fn drain(&mut self, name: &str, events: &mut Vec<NotifyEvent>) {
        let Ok(idx) = self.find(name) else { return };
        let mut buf = [0u8; 4096];
        for _ in 0..MAX_DATAGRAMS_PER_POLL {
            let Ok(n) = self.sockets[idx].1.recv(&mut buf) else { return };
            let (ready, main_pid) =
                self.sockets[idx].2.receive(&String::from_utf8_lossy(&buf[..n]));
            if ready {
                crate::logging::log(&format!("  Service '{name}' is ready (notify)"));
            }
            if ready || main_pid.is_some() {
                events.push(NotifyEvent { service_name: name.into(), ready, main_pid });
            }
        }
        if self.sockets[idx].1.recv(&mut buf).is_ok() {
            crate::logging::log(&format!("  WARNING: closing flooded NOTIFY_SOCKET for '{name}'"));
            self.unregister(name);
        }
    }

    pub fn unregister(&mut self, service_name: &str) {
        if let Ok(i) = self.find(service_name) {
            self.sockets.remove(i);
        }
        let _ = linux::fs::remove_file(format!("{NOTIFY_DIR}/{service_name}"));
    }

    pub fn clear(&mut self) {
        for (name, sock, _) in core::mem::take(&mut self.sockets) {
            drop(sock);
            let _ = linux::fs::remove_file(format!("{NOTIFY_DIR}/{name}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_is_local_to_the_polled_registration() {
        let mut manager = NotifyManager::new();
        let mut senders = Vec::new();
        for name in ["a", "b"] {
            let (rx, tx) = UnixDatagram::pair().unwrap();
            rx.0.nonblocking().unwrap();
            manager.sockets.push((name.into(), rx, Default::default()));
            tx.0.write(b"STATUS=busy\nREADY=1").unwrap();
            senders.push(tx);
        }
        let mut events = Vec::new();
        manager.drain("a", &mut events);
        assert_eq!(events.len(), 1);
        assert!(events[0].ready);
        assert_eq!(manager.sockets[0].2.status.as_deref(), Some("busy"));
        assert_eq!(manager.sockets[1].2.status.as_deref(), None);
        senders[0].0.write(b"READY=1\nSTATUS=idle").unwrap();
        manager.drain("a", &mut events);
        assert_eq!(events.len(), 1);
        assert_eq!(manager.sockets[0].2.status.as_deref(), Some("idle"));
        manager.drain("b", &mut events);
        assert_eq!(events[1].service_name, "b");
        manager.sockets.clear();
    }
}
