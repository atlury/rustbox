/// Readiness notification protocol — systemd-compatible NOTIFY_SOCKET.
///
/// Services can signal readiness by:
/// 1. Writing "READY=1" to the NOTIFY_SOCKET unix socket
/// 2. Writing their main PID with "MAINPID=<pid>"
/// 3. Sending status with "STATUS=Serving 42 connections"
///
/// Each socket is mode 0600 (and chown'd to the service's UID/GID when non-root)
/// inside `/run/rust-init/notify` (0711), preventing cross-service spoofing.

use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixDatagram;

const NOTIFY_DIR: &str = "/run/rust-init/notify";
const MAX_DATAGRAMS_PER_POLL: usize = 64;

#[derive(Debug, Clone)]
pub struct NotifyEvent {
    pub service_name: String,
    pub ready: bool,
    pub main_pid: Option<u32>,
    pub status: Option<String>,
}

pub struct NotifyManager {
    sockets: HashMap<String, UnixDatagram>,
    ready: HashMap<String, bool>,
    status: HashMap<String, String>,
}

impl Drop for NotifyManager {
    fn drop(&mut self) {
        self.clear();
    }
}

impl NotifyManager {
    pub fn new() -> Self {
        let _ = std::fs::create_dir_all(NOTIFY_DIR);
        let _ = std::fs::set_permissions(NOTIFY_DIR, std::fs::Permissions::from_mode(0o711));
        Self {
            sockets: HashMap::new(),
            ready: HashMap::new(),
            status: HashMap::new(),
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
        let _ = std::fs::create_dir_all(NOTIFY_DIR);
        let _ = std::fs::set_permissions(NOTIFY_DIR, std::fs::Permissions::from_mode(0o711));

        let sock_path = format!("{}/{}", NOTIFY_DIR, service_name);
        let _ = std::fs::remove_file(&sock_path);

        let sock = UnixDatagram::bind(&sock_path)
            .map_err(|e| format!("bind notify socket {sock_path}: {e}"))?;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
        if let Some((uid, gid)) = owner {
            if let Ok(c_path) = CString::new(sock_path.as_str()) {
                let _ = crate::syscall::chown_path(&c_path, uid, gid);
            }
        }

        sock.set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        self.sockets.insert(service_name.to_string(), sock);
        self.ready.insert(service_name.to_string(), false);

        Ok(sock_path)
    }

    /// Return `(service_name, raw_fd)` of all active notification sockets for `poll(2)`.
    pub fn poll_fds(&self) -> Vec<(String, RawFd)> {
        self.sockets
            .iter()
            .map(|(name, s)| (name.clone(), s.as_raw_fd()))
            .collect()
    }

    /// Poll all notification sockets (strictly bounded per socket per wakeup to prevent DoS).
    /// Automatically disconnects any socket sustaining a flood (> MAX_DATAGRAMS_PER_POLL queued).
    pub fn poll(&mut self) -> Vec<NotifyEvent> {
        let mut events = Vec::new();
        let mut flooded = Vec::new();
        let mut buf = [0u8; 4096];

        for (name, sock) in &self.sockets {
            let mut count = 0usize;
            for _ in 0..MAX_DATAGRAMS_PER_POLL {
                match sock.recv(&mut buf) {
                    Ok(n) => {
                        count += 1;
                        let msg = String::from_utf8_lossy(&buf[..n]);
                        let mut event = NotifyEvent {
                            service_name: name.clone(),
                            ready: false,
                            main_pid: None,
                            status: None,
                        };
                        for line in msg.lines() {
                            if line == "READY=1" {
                                if !self.ready.get(name).copied().unwrap_or(false) {
                                    self.ready.insert(name.clone(), true);
                                    event.ready = true;
                                    crate::logging::log(&format!(
                                        "  Service '{}' is ready (notify)",
                                        name
                                    ));
                                }
                            } else if let Some(status) = line.strip_prefix("STATUS=") {
                                let trimmed = status.chars().take(256).collect::<String>();
                                self.status.insert(name.clone(), trimmed.clone());
                                event.status = Some(trimmed);
                            } else if let Some(pid) = line.strip_prefix("MAINPID=") {
                                if let Ok(pid) = pid.trim().parse::<u32>() {
                                    event.main_pid = Some(pid);
                                }
                            }
                        }
                        if event.ready || event.main_pid.is_some() || event.status.is_some() {
                            events.push(event);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            if count >= MAX_DATAGRAMS_PER_POLL && sock.recv(&mut buf).is_ok() {
                flooded.push(name.clone());
            }
        }

        for name in flooded {
            crate::logging::log(&format!(
                "  WARNING: closing flooded NOTIFY_SOCKET for '{name}'"
            ));
            self.unregister(&name);
        }

        events
    }

    #[allow(dead_code)]
    pub fn is_ready(&self, service_name: &str) -> bool {
        self.ready.get(service_name).copied().unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn get_status(&self, service_name: &str) -> Option<&str> {
        self.status.get(service_name).map(|s| s.as_str())
    }

    /// Cleanup socket for a stopped service
    pub fn unregister(&mut self, service_name: &str) {
        self.sockets.remove(service_name);
        self.ready.remove(service_name);
        self.status.remove(service_name);
        let sock_path = format!("{}/{}", NOTIFY_DIR, service_name);
        let _ = std::fs::remove_file(&sock_path);
    }

    /// Close all notify sockets before shutdown/unmount.
    pub fn clear(&mut self) {
        let names: Vec<String> = self.sockets.keys().cloned().collect();
        for name in names {
            self.unregister(&name);
        }
    }
}
