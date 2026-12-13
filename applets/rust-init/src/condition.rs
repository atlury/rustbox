/// Runtime condition monitoring for reactive service management.
///
/// Conditions are typed predicates that are polled each supervision cycle.
/// Loss of a required condition stops the service. Recovery permits launch.
///
/// Condition types:
///   pid/<name>          — true when /run/<name>.pid exists
///   net/route/default   — true when a default route exists
///   net/iface/<name>    — true when interface operstate is "up"
///   path/<filepath>     — true when the path exists
///   usr/<name>          — true when /run/rust-init/cond/<name> exists
///   cmdline/<pattern>   — true when /proc/cmdline contains pattern (static, checked once)
///
/// Prefix `!` makes a condition non-blocking: the service starts without
/// waiting for it at boot or on manual restart. Automatic retries wait for it.
use rustbox_init_core::Gate;

const COND_DIR: &str = "/run/rust-init/cond";

/// A parsed condition with its type and blocking behavior.
#[derive(Debug)]
struct Condition {
    pub kind: ConditionKind,
    pub blocking: bool, // if true, service won't start until condition is met
}

#[derive(Debug)]
enum ConditionKind {
    /// /run/<name>.pid exists
    Pid(String),
    /// Default route exists in /proc/net/route
    NetRouteDefault,
    /// /sys/class/net/<iface>/operstate is "up"
    NetIface(String),
    /// Arbitrary path exists
    Path(String),
    /// User-defined: /run/rust-init/cond/<name> exists
    User(String),
    /// Kernel cmdline contains pattern (static — never transitions)
    Cmdline(String),
}

impl Condition {
    /// Parse a condition string like "!pid/syslogd" or "net/route/default"
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }

        let (blocking, body) = if let Some(rest) = s.strip_prefix('!') {
            (false, rest.trim())
        } else {
            (true, s)
        };

        let kind = if let Some(name) = body.strip_prefix("pid/") {
            ConditionKind::Pid(name.to_string())
        } else if body == "net/route/default" {
            ConditionKind::NetRouteDefault
        } else if let Some(iface) = body.strip_prefix("net/iface/") {
            ConditionKind::NetIface(iface.to_string())
        } else if let Some(path) = body.strip_prefix("path/") {
            ConditionKind::Path(path.to_string())
        } else if let Some(name) = body.strip_prefix("usr/") {
            ConditionKind::User(name.to_string())
        } else if let Some(pattern) = body.strip_prefix("cmdline/") {
            ConditionKind::Cmdline(pattern.to_string())
        } else {
            // Legacy: bare string = cmdline match (backward compat)
            ConditionKind::Cmdline(body.to_string())
        };

        Some(Condition { kind, blocking })
    }

    /// Evaluate whether this condition is currently true.
    fn check(&self) -> bool {
        match &self.kind {
            ConditionKind::Pid(name) => {
                // Validate name: no path traversal
                if name.contains('/') || name.contains('\0') || name.contains("..") {
                    return false;
                }
                std::path::Path::new(&format!("/run/{name}.pid")).exists()
            }
            ConditionKind::NetRouteDefault => check_default_route(),
            ConditionKind::NetIface(iface) => {
                // Validate: no path traversal
                if iface.contains('/') || iface.contains('\0') || iface.contains("..") {
                    return false;
                }
                std::fs::read_to_string(format!("/sys/class/net/{iface}/operstate"))
                    .map(|s| s.trim() == "up")
                    .unwrap_or(false)
            }
            ConditionKind::Path(path) => {
                // Require absolute path, reject traversal
                if !path.starts_with('/') || path.contains("..") || path.contains('\0') {
                    return false;
                }
                std::path::Path::new(path).exists()
            }
            ConditionKind::User(name) => {
                // Validate: no path traversal
                if name.contains('/') || name.contains('\0') || name.contains("..") {
                    return false;
                }
                std::path::Path::new(&format!("{COND_DIR}/{name}")).exists()
            }
            ConditionKind::Cmdline(pattern) => std::fs::read_to_string("/proc/cmdline")
                .map(|s| s.contains(pattern.as_str()))
                .unwrap_or(false),
        }
    }
}

pub fn setup() {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::create_dir_all(COND_DIR);
    let _ = std::fs::set_permissions(COND_DIR, std::fs::Permissions::from_mode(0o700));
}

#[derive(Debug, Default)]
pub struct Conditions {
    dynamic: Box<[Condition]>,
    fixed: Gate,
    pub current: Gate,
}

impl Conditions {
    pub fn new(spec: &str) -> Self {
        let mut fixed = Gate::Ready;
        let dynamic = spec
            .split(',')
            .filter_map(Condition::parse)
            .filter(|c| {
                if !matches!(c.kind, ConditionKind::Cmdline(_)) {
                    return true;
                }
                fixed.observe(c.blocking, c.check());
                false
            })
            .collect();
        let mut state = Self {
            dynamic,
            fixed,
            current: fixed,
        };
        state.poll();
        state
    }

    pub fn dynamic(&self) -> bool {
        !self.dynamic.is_empty()
    }

    pub fn poll(&mut self) -> Option<bool> {
        let previous = self.current.can_start();
        self.current = self.fixed;
        for c in &self.dynamic {
            self.current.observe(c.blocking, c.check());
        }
        let ready = self.current.can_start();
        (ready != previous).then_some(ready)
    }
}

/// Check /proc/net/route for a default route (destination 00000000).
fn check_default_route() -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/net/route") else {
        return false;
    };
    // Skip header line, check for 00000000 in destination column (2nd field)
    for line in text.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _iface = fields.next();
        if let Some(dest) = fields.next() {
            if dest == "00000000" {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_edges_and_static_gates() {
        let path = std::env::temp_dir().join(format!("gate-{}", std::process::id()));
        let spec = format!("path/{}", path.display());
        let missing = "cmdline/__rust_init_absent_cmdline_flag__";
        let mut live = Conditions::new(&spec);
        let mut mixed = Conditions::new(&format!("!{missing},{spec}"));
        let mut blocked = Conditions::new(&format!("{missing},{spec}"));
        let mut optional = Conditions::new(&format!("!{missing},!{spec}"));
        assert!(!live.current.can_start());
        assert!(optional.current.can_start());
        assert!(!Conditions::new(missing).dynamic());
        assert!(Conditions::new("").current.all_met());
        assert_eq!(live.poll(), None);
        std::fs::File::create_new(&path).unwrap();
        assert_eq!(live.poll(), Some(true));
        assert_eq!(mixed.poll(), Some(true));
        assert_eq!(mixed.current, Gate::OptionalMissing);
        assert_eq!(live.poll(), None);
        assert_eq!(blocked.poll(), None);
        assert!(!blocked.current.can_start());
        assert_eq!(optional.poll(), None);
        assert!(!optional.current.all_met());
        std::fs::remove_file(path).unwrap();
        assert_eq!(live.poll(), Some(false));
        assert_eq!(mixed.poll(), Some(false));
        assert_eq!(live.poll(), None);
    }
}
