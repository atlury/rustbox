use crate::prelude::*;
/// Cgroup v2 support — memory and CPU limits for services.
///
/// Creates /sys/fs/cgroup/rust-init/<service-name>/ and sets limits.
/// Moves service PID into the cgroup after spawn.

use linux::fs::Path;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const CGROUP_PREFIX: &str = "rust-init";

/// Check if cgroup v2 is available
pub fn cgroup_v2_available() -> bool {
    // cgroup v2 has a single unified hierarchy at /sys/fs/cgroup
    // Check for the cgroup.controllers file which only exists in v2
    Path::new(CGROUP_ROOT).join("cgroup.controllers").exists()
}

/// Create a cgroup for a service and set limits
pub fn setup_cgroup(
    service_name: &str,
    memory_limit: Option<&str>,
    cpu_limit: Option<&str>,
) -> Result<String, String> {
    if !cgroup_v2_available() {
        return Err("cgroup v2 not available".into());
    }

    let cgroup_path = format!("{}/{}/{}", CGROUP_ROOT, CGROUP_PREFIX, service_name);

    // Enable controllers in parent first
    let parent = format!("{}/{}", CGROUP_ROOT, CGROUP_PREFIX);
    linux::fs::create_dir_all(&parent).map_err(|e| format!("create cgroup parent: {e}"))?;

    // Enable memory and cpu controllers in parent
    let subtree_control = format!("{}/cgroup.subtree_control", CGROUP_ROOT);
    if Path::new(&subtree_control).exists() {
        let _ = linux::fs::write(&subtree_control, "+memory +cpu +pids");
    }
    let parent_subtree = format!("{}/cgroup.subtree_control", parent);
    if Path::new(&parent_subtree).exists() {
        let _ = linux::fs::write(&parent_subtree, "+memory +cpu +pids");
    }

    // Create service cgroup
    linux::fs::create_dir_all(&cgroup_path).map_err(|e| format!("create cgroup: {e}"))?;

    // Set memory limit
    if let Some(limit) = memory_limit {
        let bytes = parse_size(limit)?;
        let mem_max = format!("{}/memory.max", cgroup_path);
        linux::fs::write(&mem_max, bytes.to_string())
            .map_err(|e| format!("set memory.max: {e}"))?;

        // Also set memory.swap.max to 0 (no swap for deterministic inference)
        let swap_max = format!("{}/memory.swap.max", cgroup_path);
        let _ = linux::fs::write(&swap_max, "0");

        crate::logging::log(&format!("  Cgroup {service_name}: memory.max={limit}"));
    }

    // Set CPU limit
    if let Some(limit) = cpu_limit {
        let (quota, period) = parse_cpu_limit(limit)?;
        let cpu_max = format!("{}/cpu.max", cgroup_path);
        linux::fs::write(&cpu_max, format!("{quota} {period}"))
            .map_err(|e| format!("set cpu.max: {e}"))?;

        crate::logging::log(&format!("  Cgroup {service_name}: cpu.max={limit}"));
    }

    Ok(cgroup_path)
}

/// Move a PID into a cgroup
pub fn assign_pid(cgroup_path: &str, pid: u32) -> Result<(), String> {
    let procs = format!("{}/cgroup.procs", cgroup_path);
    linux::fs::write(&procs, pid.to_string())
        .map_err(|e| format!("assign pid {pid} to cgroup: {e}"))
}

/// Remove a service's cgroup (after service stops)
pub fn cleanup_cgroup(service_name: &str) {
    let cgroup_path = format!("{}/{}/{}", CGROUP_ROOT, CGROUP_PREFIX, service_name);
    // Can only remove empty cgroups — rmdir will fail if procs still inside
    let _ = linux::fs::remove_dir(&cgroup_path);
}

/// Parse a human-readable size string into bytes
/// Examples: "4G", "512M", "1024K", "1073741824"
fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty size".into());
    }

    let (num_str, multiplier) = if s.ends_with('G') || s.ends_with('g') {
        (&s[..s.len() - 1], 1024 * 1024 * 1024)
    } else if s.ends_with('M') || s.ends_with('m') {
        (&s[..s.len() - 1], 1024 * 1024)
    } else if s.ends_with('K') || s.ends_with('k') {
        (&s[..s.len() - 1], 1024)
    } else {
        (s, 1)
    };

    let num: u64 = num_str.parse()
        .map_err(|e| format!("invalid size '{s}': {e}"))?;

    num.checked_mul(multiplier)
        .ok_or_else(|| format!("size overflow: '{s}'"))
}

/// Parse a CPU limit string into (quota_us, period_us) for cpu.max
/// Examples: "200%" → 2 cores → (200000, 100000)
///           "50%"  → half a core → (50000, 100000)
///           "1.5"  → 1.5 cores → (150000, 100000)
fn parse_fixed_u64(s: &str, scale: u64) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (whole_s, frac_s) = match s.split_once('.') {
        Some((w, f)) => {
            if (w.is_empty() && f.is_empty()) || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (w, f)
        }
        None => (s, ""),
    };
    let whole = if whole_s.is_empty() {
        0
    } else {
        whole_s.parse::<u64>().ok()?
    };
    let mut frac_num = 0u64;
    let mut frac_den = 1u64;
    for &b in frac_s.as_bytes().iter().take(6) {
        frac_num = frac_num * 10 + u64::from(b - b'0');
        frac_den *= 10;
    }
    whole
        .checked_mul(scale)?
        .checked_add(frac_num.saturating_mul(scale) / frac_den)
}

fn parse_cpu_limit(s: &str) -> Result<(u64, u64), String> {
    let s = s.trim();
    let period: u64 = 100_000; // 100ms default period
    let (val, scale) = match s.strip_suffix('%') {
        Some(pct) => (pct, period / 100),
        None => (s, period),
    };
    let quota = parse_fixed_u64(val, scale).ok_or_else(|| format!("invalid cpu limit '{s}'"))?;
    Ok((quota, period))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_size() {
        assert_eq!(parse_size("4G").unwrap(), 4 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("512M").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_size("1024").unwrap(), 1024);
    }

    #[test]
    fn test_parse_cpu() {
        let (q, p) = parse_cpu_limit("200%").unwrap();
        assert_eq!(p, 100_000);
        assert_eq!(q, 200_000);

        let (q, _) = parse_cpu_limit("1.5").unwrap();
        assert_eq!(q, 150_000);
    }
}
