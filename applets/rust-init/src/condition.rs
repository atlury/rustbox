/// Runtime condition monitoring for reactive service management.
///
/// Conditions are typed predicates that are polled each supervision cycle.
/// When all conditions for a service are met, it is started.
/// When any condition becomes unmet, the service is stopped.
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
/// waiting for it at boot, but still reacts to transitions at runtime.

use std::collections::HashMap;

const COND_DIR: &str = "/run/rust-init/cond";

/// A parsed condition with its type and blocking behavior.
#[derive(Debug, Clone)]
pub struct Condition {
    pub kind: ConditionKind,
    pub blocking: bool,   // if true, service won't start until condition is met
}

#[derive(Debug, Clone)]
pub enum ConditionKind {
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

        Some(Condition {
            kind,
            blocking,
        })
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
            ConditionKind::Cmdline(pattern) => {
                std::fs::read_to_string("/proc/cmdline")
                    .map(|s| s.contains(pattern.as_str()))
                    .unwrap_or(false)
            }
        }
    }
}

/// Parse a comma-separated condition string into a list of Conditions.
pub fn parse_conditions(s: &str) -> Vec<Condition> {
    s.split(',')
        .filter_map(|part| Condition::parse(part))
        .collect()
}

/// Tracks condition states and detects transitions.
pub struct ConditionMonitor {
    /// Per-service: list of conditions and their last-known state
    service_conditions: HashMap<String, Vec<(Condition, bool)>>,
}

impl ConditionMonitor {
    pub fn new() -> Self {
        Self {
            service_conditions: HashMap::new(),
        }
    }

    /// Create the usr/ condition directory
    pub fn setup() {
        let _ = std::fs::create_dir_all(COND_DIR);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(COND_DIR, std::fs::Permissions::from_mode(0o700));
        }
    }

    /// Register conditions for a service. Returns whether all blocking conditions
    /// are currently met (i.e., the service can start immediately).
    pub fn register(&mut self, service_name: &str, conditions: &[Condition]) -> bool {
        if conditions.is_empty() {
            return true;
        }

        let states: Vec<(Condition, bool)> = conditions.iter()
            .map(|c| {
                let met = c.check();
                (c.clone(), met)
            })
            .collect();

        // Can start if all blocking conditions are met
        let can_start = states.iter().all(|(c, met)| *met || !c.blocking);

        self.service_conditions.insert(service_name.to_string(), states);
        can_start
    }

    /// Remove condition tracking for a service.
    pub fn unregister(&mut self, service_name: &str) {
        self.service_conditions.remove(service_name);
    }

    /// Poll all conditions. Returns two lists:
    /// - services whose conditions transitioned to ALL-met (should be started)
    /// - services whose conditions transitioned to NOT-all-met (should be stopped)
    pub fn poll(&mut self) -> (Vec<String>, Vec<String>) {
        let mut start = Vec::new();
        let mut stop = Vec::new();

        for (svc_name, conditions) in &mut self.service_conditions {
            let was_all_met = conditions.iter().all(|(_, prev)| *prev);

            // Re-evaluate each condition
            for (cond, state) in conditions.iter_mut() {
                *state = cond.check();
            }

            let now_all_met = conditions.iter().all(|(_, cur)| *cur);

            if !was_all_met && now_all_met {
                start.push(svc_name.clone());
            } else if was_all_met && !now_all_met {
                stop.push(svc_name.clone());
            }
        }

        (start, stop)
    }

    /// Check if all blocking conditions for a service are currently met (respecting `!` prefix).
    pub fn can_start(&self, service_name: &str) -> bool {
        self.service_conditions
            .get(service_name)
            .map(|conds| conds.iter().all(|(c, met)| *met || !c.blocking))
            .unwrap_or(true)
    }

    /// Check if all conditions for a service are currently met.
    pub fn all_met(&self, service_name: &str) -> bool {
        self.service_conditions
            .get(service_name)
            .map(|conds| conds.iter().all(|(_, met)| *met))
            .unwrap_or(true)
    }

    /// Check if any registered condition is dynamic (non-`cmdline/`).
    /// Static `cmdline/` conditions never change after boot and do not need periodic wakeups.
    pub fn has_dynamic_conditions(&self) -> bool {
        self.service_conditions.values().any(|conds| {
            conds
                .iter()
                .any(|(c, _)| !matches!(c.kind, ConditionKind::Cmdline(_)))
        })
    }

    /// Check if any runtime conditions are registered across all services.
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.service_conditions.is_empty()
    }

    /// Check if a service has any conditions registered.
    #[allow(dead_code)]
    pub fn has_conditions(&self, service_name: &str) -> bool {
        self.service_conditions
            .get(service_name)
            .map(|c| !c.is_empty())
            .unwrap_or(false)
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
