/// Console / TTY discovery from kernel cmdline for controlling terminal allocation.

use std::path::Path;

/// Check that a TTY device name (without `/dev/` prefix) is a safe terminal name
/// (e.g. `tty1`, `ttyS0`, `hvc0`, `ttyAMA0`, `console`, `pts/0`, `vc/1`) and never
/// a block device, `/dev/shm/...` path, or traversal sequence.
fn is_safe_tty_subpath(rel: &str) -> bool {
    if rel.is_empty() || rel.len() > 64 || rel.contains("..") || rel.contains('\0') {
        return false;
    }
    if let Some(pts_idx) = rel.strip_prefix("pts/") {
        return !pts_idx.is_empty() && pts_idx.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(vc_idx) = rel.strip_prefix("vc/") {
        return !vc_idx.is_empty() && vc_idx.bytes().all(|b| b.is_ascii_digit());
    }
    if rel.contains('/') {
        return false;
    }
    (rel == "console"
        || rel.starts_with("tty")
        || rel.starts_with("hvc")
        || rel.starts_with("xvc")
        || rel.starts_with("hvsi")
        || rel.starts_with("sclp"))
        && rel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parse kernel command line for `console=` parameters (e.g., `console=ttyS0,115200` → `"ttyS0"`).
pub fn parse_consoles_from(cmdline: &str) -> Vec<String> {
    let mut consoles = Vec::new();
    for param in cmdline.split_whitespace() {
        if let Some(val) = param.strip_prefix("console=") {
            let dev = val.split(',').next().unwrap_or(val).trim();
            let rel = dev.strip_prefix("/dev/").unwrap_or(dev);
            if is_safe_tty_subpath(rel) {
                consoles.push(dev.to_string());
            }
        }
    }
    consoles
}

/// Resolve the preferred interactive TTY device path for a job-control shell.
///
/// Linux treats the *last* `console=` parameter as the primary interactive console.
/// `tty0` is mapped to `/dev/tty1` so `setsid()` + `TIOCSCTTY` acquires a real VT
/// with signal forwarding (`Ctrl+C`) and job control instead of `/dev/console`.
pub fn detect_interactive_tty() -> String {
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    select_interactive_tty(&cmdline, |path| Path::new(path).exists())
}

pub fn select_interactive_tty<F>(cmdline: &str, mut exists: F) -> String
where
    F: FnMut(&str) -> bool,
{
    let consoles = parse_consoles_from(cmdline);
    for dev in consoles.iter().rev() {
        let candidate = if dev == "tty0" || dev == "/dev/tty0" {
            "/dev/tty1".to_string()
        } else if dev.starts_with("/dev/") {
            dev.clone()
        } else {
            format!("/dev/{dev}")
        };
        if exists(&candidate) {
            return candidate;
        }
    }

    for fallback in ["/dev/tty1", "/dev/ttyS0", "/dev/hvc0", "/dev/ttyAMA0", "/dev/console"] {
        if exists(fallback) {
            return fallback.to_string();
        }
    }

    "/dev/console".to_string()
}

/// Resolve an explicit service `tty` configuration (`"auto"` → primary interactive TTY,
/// bare `"ttyS0"` → `"/dev/ttyS0"`, or absolute `"/dev/tty1"` / `"/dev/pts/0"`).
/// Rejects non-TTY paths such as `/dev/sda` or `/dev/shm/*`.
pub fn resolve_service_tty(spec: &str) -> Option<String> {
    let s = spec.trim();
    if s.is_empty() || s.contains("..") || s.contains('\0') {
        return None;
    }
    if s == "auto" {
        return Some(detect_interactive_tty());
    }
    let rel = if let Some(r) = s.strip_prefix("/dev/") {
        r
    } else if !s.starts_with('/') {
        s
    } else {
        return None;
    };
    if !is_safe_tty_subpath(rel) {
        return None;
    }
    Some(format!("/dev/{rel}"))
}

#[cfg(test)]
mod tests {
    use super::{parse_consoles_from, resolve_service_tty, select_interactive_tty};

    #[test]
    fn parses_last_console_and_maps_tty0_to_tty1() {
        let cmdline = "quiet console=tty0 console=ttyS0,115200n8 root=/dev/vda";
        assert_eq!(parse_consoles_from(cmdline), vec!["tty0", "ttyS0"]);
        let chosen = select_interactive_tty(cmdline, |p| p == "/dev/ttyS0" || p == "/dev/tty1");
        assert_eq!(chosen, "/dev/ttyS0");

        let vt = select_interactive_tty("console=tty0", |p| p == "/dev/tty1");
        assert_eq!(vt, "/dev/tty1");
    }

    #[test]
    fn resolves_valid_ttys_and_rejects_non_tty_or_traversal_specs() {
        assert_eq!(resolve_service_tty("tty1").as_deref(), Some("/dev/tty1"));
        assert_eq!(resolve_service_tty("/dev/ttyS0").as_deref(), Some("/dev/ttyS0"));
        assert_eq!(resolve_service_tty("/dev/pts/3").as_deref(), Some("/dev/pts/3"));
        assert_eq!(resolve_service_tty("../etc/passwd"), None);
        assert_eq!(resolve_service_tty("/dev/sda"), None);
        assert_eq!(resolve_service_tty("/dev/shm/evil"), None);
        assert_eq!(resolve_service_tty("/dev/mem"), None);
    }
}
